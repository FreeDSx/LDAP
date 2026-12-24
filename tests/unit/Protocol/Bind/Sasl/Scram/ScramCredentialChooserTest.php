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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\Bind\Sasl\Scram;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Protocol\Bind\Sasl\Scram\ScramCredentialChooser;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Auth\SaslIdentity;
use FreeDSx\Sasl\Mechanism\MechanismName;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Protocol\FixedScramMockSecret;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class ScramCredentialChooserTest extends TestCase
{
    use ServerContainerTrait;

    /**
     * The RFC 7677 example credential for the password "pencil".
     */
    private const UNPREFIXED_VERIFIER = 'SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ=='
        . '$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=';

    private const VERIFIER = '{SCRAM-SHA-256}' . self::UNPREFIXED_VERIFIER;

    private const USER_DN = 'cn=user,dc=example,dc=com';

    private ScramCredentialChooser $subject;

    protected function setUp(): void
    {
        $this->subject = $this->chooserWith(new FixedScramMockSecret());
    }

    public function test_an_unknown_name_gets_the_same_salt_on_every_attempt(): void
    {
        self::assertSame(
            $this->mockSaltOf('alice'),
            $this->mockSaltOf('alice'),
        );
    }

    public function test_spellings_of_one_name_get_one_salt(): void
    {
        self::assertSame(
            [
                $this->mockSaltOf('alice'),
                $this->mockSaltOf('alice'),
                $this->mockSaltOf('alice smith'),
                $this->mockSaltOf('uid=alice,dc=example,dc=com'),
            ],
            [
                $this->mockSaltOf('ALICE'),
                $this->mockSaltOf(' alice '),
                $this->mockSaltOf('alice  smith'),
                $this->mockSaltOf('UID=Alice, DC=example, DC=com'),
            ],
        );
    }

    public function test_another_name_gets_another_salt(): void
    {
        self::assertNotSame(
            $this->mockSaltOf('alice'),
            $this->mockSaltOf('bob'),
        );
    }

    public function test_another_mechanism_gets_another_salt_for_the_same_name(): void
    {
        self::assertNotSame(
            $this->mockSaltOf('alice'),
            $this->mockSaltOf(
                'alice',
                MechanismName::SCRAM_SHA1,
            ),
        );
    }

    public function test_another_secret_gets_another_salt_for_the_same_name(): void
    {
        $other = $this->chooserWith(new FixedScramMockSecret('fedcba9876543210fedcba9876543210'));

        self::assertNotSame(
            $this->mockSaltOf('alice'),
            $other->choose(
                'alice',
                MechanismName::SCRAM_SHA256,
                null,
            )->credential->getSalt(),
        );
    }

    public function test_a_mock_has_the_configured_iterations(): void
    {
        $choice = $this->subject->choose(
            'alice',
            MechanismName::SCRAM_SHA256,
            null,
        );

        self::assertTrue($choice->isMock());
        self::assertSame(
            4096,
            $choice->credential->getIterations(),
        );
    }

    public function test_a_stored_verifier_answers_its_own_mechanism(): void
    {
        $choice = $this->subject->choose(
            'user',
            MechanismName::SCRAM_SHA256,
            $this->identityWith(self::VERIFIER),
        );

        self::assertFalse($choice->isMock());
        self::assertTrue($choice->credential->isPassword('pencil'));
    }

    public function test_a_verifier_without_its_scheme_prefix_is_still_a_verifier(): void
    {
        $choice = $this->subject->choose(
            'user',
            MechanismName::SCRAM_SHA256,
            $this->identityWith(self::UNPREFIXED_VERIFIER),
        );

        self::assertFalse($choice->isMock());
        self::assertTrue($choice->credential->isPassword('pencil'));
        self::assertFalse($choice->credential->isPassword(self::UNPREFIXED_VERIFIER));
    }

    public function test_a_stored_verifier_of_another_hash_than_the_mechanisms_gets_a_mock(): void
    {
        self::assertTrue($this->subject->choose(
            'user',
            MechanismName::SCRAM_SHA1,
            $this->identityWith(self::VERIFIER),
        )->isMock());
    }

    public function test_a_stored_verifier_over_the_limits_gets_a_mock(): void
    {
        self::assertTrue($this->subject->choose(
            'user',
            MechanismName::SCRAM_SHA256,
            $this->identityWith('{SCRAM-SHA-256}SCRAM-SHA-256$4096:c2FsdA=='),
        )->isMock());
    }

    public function test_a_cleartext_password_is_derived_with_the_mock_salt(): void
    {
        $choice = $this->subject->choose(
            'user',
            MechanismName::SCRAM_SHA1,
            $this->identityWith('pencil'),
        );

        self::assertFalse($choice->isMock());
        self::assertTrue($choice->credential->isPassword('pencil'));
        self::assertSame(
            $this->mockSaltOf(
                'user',
                MechanismName::SCRAM_SHA1,
            ),
            $choice->credential->getSalt(),
        );
    }

    public function test_a_one_way_hash_gets_a_mock(): void
    {
        self::assertTrue($this->subject->choose(
            'user',
            MechanismName::SCRAM_SHA256,
            $this->identityWith('{SSHA}c2FsdGVkaGFzaA=='),
        )->isMock());
    }

    public function test_a_cleartext_password_saslprep_refuses_gets_a_mock(): void
    {
        self::assertTrue($this->subject->choose(
            'user',
            MechanismName::SCRAM_SHA256,
            $this->identityWith("pen\x07cil"),
        )->isMock());
    }

    public function test_a_cleartext_password_saslprep_empties_gets_a_mock(): void
    {
        self::assertTrue($this->subject->choose(
            'user',
            MechanismName::SCRAM_SHA256,
            $this->identityWith("\u{00AD}"),
        )->isMock());
    }

    private function mockSaltOf(
        string $username,
        MechanismName $mechanism = MechanismName::SCRAM_SHA256,
    ): string {
        return $this->subject->choose(
            $username,
            $mechanism,
            null,
        )->credential->getSalt();
    }

    private function identityWith(string $password): SaslIdentity
    {
        return new SaslIdentity(
            [$password],
            new Dn(self::USER_DN),
        );
    }

    private function chooserWith(FixedScramMockSecret $secret): ScramCredentialChooser
    {
        return new ScramCredentialChooser(
            $secret,
            $this->fromContainer(
                PasswordStorageService::class,
                options: TestServerOptions::cheaplyHashed(),
            ),
            4096,
        );
    }
}
