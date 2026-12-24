<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Tests\Unit\FreeDSx\Ldap\Protocol\Bind\Sasl\OptionsBuilder;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Bind\Sasl\OptionsBuilder\ScramMechanismOptionsBuilder;
use FreeDSx\Ldap\Protocol\Bind\Sasl\Scram\ScramCredentialChooser;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Auth\SaslIdentity;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Mechanism\ScramCredential;
use FreeDSx\Sasl\Options\ChallengeOptionsInterface;
use FreeDSx\Sasl\Options\ScramOptions;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Protocol\FixedScramMockSecret;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

use function strlen;
use function substr;

final class ScramMechanismOptionsBuilderTest extends TestCase
{
    use ServerContainerTrait;

    /**
     * The RFC 7677 example credential for the password "pencil".
     */
    private const VERIFIER = '{SCRAM-SHA-256}SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ=='
        . '$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=';

    private const CLIENT_FIRST = 'n,,n=user,r=nonce';

    private const CLIENT_FINAL = 'c=biws,r=fullnonce,p=proof==';

    private const USER_DN = 'cn=user,dc=example,dc=com';

    private PasswordAuthenticatableInterface&MockObject $handler;

    private ScramMechanismOptionsBuilder $subject;

    protected function setUp(): void
    {
        $this->handler = $this->createMock(PasswordAuthenticatableInterface::class);
        $this->subject = $this->builderWith(new FixedScramMockSecret());
    }

    public function test_it_returns_null_when_no_bytes_received(): void
    {
        self::assertNull($this->subject->buildOptions(
            null,
            MechanismName::SCRAM_SHA256,
        ));
    }

    public function test_the_client_first_message_is_answered_with_the_stored_verifier(): void
    {
        $this->handler
            ->expects(self::once())
            ->method('getSaslIdentity')
            ->with(
                'user',
                MechanismName::SCRAM_SHA256,
            )
            ->willReturn($this->verifierIdentity());

        self::assertEquals(
            ScramCredential::fromString(substr(
                self::VERIFIER,
                strlen('{SCRAM-SHA-256}'),
            )),
            self::credentialOf($this->subject->buildOptions(
                self::CLIENT_FIRST,
                MechanismName::SCRAM_SHA256,
            )),
        );
    }

    public function test_the_client_final_message_reads_the_identity_again_and_acts_as_it(): void
    {
        $this->handler
            ->expects(self::exactly(2))
            ->method('getSaslIdentity')
            ->willReturn($this->verifierIdentity());

        $first = $this->subject->buildOptions(
            self::CLIENT_FIRST,
            MechanismName::SCRAM_SHA256,
        );
        $final = $this->subject->buildOptions(
            self::CLIENT_FINAL,
            MechanismName::SCRAM_SHA256,
        );

        self::assertSame(
            self::credentialOf($first),
            self::credentialOf($final),
        );
        self::assertSame(
            self::USER_DN,
            $this->subject->getResolvedDn()?->toString(),
        );
        self::assertFalse($this->subject->lacksSecret());
    }

    public function test_a_password_changed_between_the_rounds_no_longer_verifies(): void
    {
        $this->handler
            ->method('getSaslIdentity')
            ->willReturnOnConsecutiveCalls(
                $this->verifierIdentity(),
                new SaslIdentity(
                    ['{SCRAM-SHA-256}changed'],
                    new Dn(self::USER_DN),
                ),
            );

        $first = self::credentialOf($this->subject->buildOptions(
            self::CLIENT_FIRST,
            MechanismName::SCRAM_SHA256,
        ));
        $final = self::credentialOf($this->subject->buildOptions(
            self::CLIENT_FINAL,
            MechanismName::SCRAM_SHA256,
        ));

        self::assertSame(
            [
                $first->getSalt(),
                $first->getIterations(),
            ],
            [
                $final->getSalt(),
                $final->getIterations(),
            ],
        );
        self::assertNotSame(
            $first->getStoredKey(),
            $final->getStoredKey(),
        );
        self::assertNull($this->subject->getResolvedDn());
    }

    public function test_an_account_gone_by_the_client_final_message_no_longer_verifies(): void
    {
        $this->handler
            ->method('getSaslIdentity')
            ->willReturnOnConsecutiveCalls(
                $this->verifierIdentity(),
                null,
            );

        $first = self::credentialOf($this->subject->buildOptions(
            self::CLIENT_FIRST,
            MechanismName::SCRAM_SHA256,
        ));
        $final = self::credentialOf($this->subject->buildOptions(
            self::CLIENT_FINAL,
            MechanismName::SCRAM_SHA256,
        ));

        self::assertNotSame(
            $first->getStoredKey(),
            $final->getStoredKey(),
        );
        self::assertNull($this->subject->getResolvedDn());
    }

    public function test_an_unknown_name_is_reported_as_lacking_a_secret_and_not_read_again(): void
    {
        $this->handler
            ->expects(self::once())
            ->method('getSaslIdentity')
            ->willReturn(null);

        $first = $this->subject->buildOptions(
            self::CLIENT_FIRST,
            MechanismName::SCRAM_SHA256,
        );
        $final = $this->subject->buildOptions(
            self::CLIENT_FINAL,
            MechanismName::SCRAM_SHA256,
        );

        self::assertSame(
            self::credentialOf($first),
            self::credentialOf($final),
        );
        self::assertTrue($this->subject->lacksSecret());
        self::assertNull($this->subject->getResolvedDn());
    }

    public function test_a_second_client_first_message_does_not_change_the_name(): void
    {
        $this->handler
            ->expects(self::once())
            ->method('getSaslIdentity')
            ->with(
                'nobody',
                MechanismName::SCRAM_SHA256,
            )
            ->willReturn(null);

        $first = $this->subject->buildOptions(
            'n,,n=nobody,r=nonce',
            MechanismName::SCRAM_SHA256,
        );
        $second = $this->subject->buildOptions(
            self::CLIENT_FIRST,
            MechanismName::SCRAM_SHA256,
        );

        self::assertSame(
            self::credentialOf($first),
            self::credentialOf($second),
        );
        self::assertTrue($this->subject->lacksSecret());
    }

    public function test_a_lookup_that_fails_is_answered_as_an_unknown_name(): void
    {
        $this->handler
            ->method('getSaslIdentity')
            ->willThrowException(new RuntimeException('The backend is down.'));

        $this->subject->buildOptions(
            self::CLIENT_FIRST,
            MechanismName::SCRAM_SHA256,
        );

        self::assertTrue($this->subject->lacksSecret());
    }

    public function test_a_server_without_the_secret_answers_every_name_as_unavailable(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNAVAILABLE);

        $this->builderWith(new FixedScramMockSecret(null))->buildOptions(
            self::CLIENT_FIRST,
            MechanismName::SCRAM_SHA256,
        );
    }

    public function test_it_throws_protocol_error_when_client_final_received_before_client_first(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::PROTOCOL_ERROR);

        $this->subject->buildOptions(
            self::CLIENT_FINAL,
            MechanismName::SCRAM_SHA256,
        );
    }

    public function test_it_throws_protocol_error_when_client_first_has_no_username_field(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::PROTOCOL_ERROR);

        $this->subject->buildOptions(
            'n,,r=nonce-only',
            MechanismName::SCRAM_SHA256,
        );
    }

    public function test_it_decodes_rfc5802_encoded_username(): void
    {
        $this->handler
            ->expects(self::once())
            ->method('getSaslIdentity')
            ->with(
                'user,name=test',
                MechanismName::SCRAM_SHA256,
            )
            ->willReturn(null);

        $this->subject->buildOptions(
            'n,,n=user=2Cname=3Dtest,r=nonce',
            MechanismName::SCRAM_SHA256,
        );
    }

    public function test_it_reads_the_username_after_a_channel_binding_gs2_header(): void
    {
        $this->handler
            ->expects(self::once())
            ->method('getSaslIdentity')
            ->with(
                'user',
                MechanismName::SCRAM_SHA256_PLUS,
            )
            ->willReturn(null);

        $this->subject->buildOptions(
            'p=tls-unique,,n=user,r=nonce',
            MechanismName::SCRAM_SHA256_PLUS,
        );
    }

    public function test_it_reads_the_username_from_a_client_first_without_gs2_header(): void
    {
        $this->handler
            ->expects(self::once())
            ->method('getSaslIdentity')
            ->with(
                'user',
                MechanismName::SCRAM_SHA256,
            )
            ->willReturn(null);

        $this->subject->buildOptions(
            'n=user,r=nonce',
            MechanismName::SCRAM_SHA256,
        );
    }

    private function verifierIdentity(): SaslIdentity
    {
        return new SaslIdentity(
            [self::VERIFIER],
            new Dn(self::USER_DN),
        );
    }

    private function builderWith(FixedScramMockSecret $secret): ScramMechanismOptionsBuilder
    {
        return new ScramMechanismOptionsBuilder(
            $this->handler,
            new ScramCredentialChooser(
                $secret,
                $this->fromContainer(
                    PasswordStorageService::class,
                    options: TestServerOptions::cheaplyHashed(),
                ),
                4096,
            ),
        );
    }

    private static function credentialOf(?ChallengeOptionsInterface $options): ScramCredential
    {
        self::assertInstanceOf(
            ScramOptions::class,
            $options,
        );

        $credential = $options->getCredential();
        self::assertNotNull($credential);

        return $credential;
    }
}
