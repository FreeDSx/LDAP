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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordModify\NewPassword;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\HashCostCeiling;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Config\PasswordHashLimits;
use FreeDSx\Ldap\Server\Config\PasswordStorage;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\DefaultPolicySource;
use FreeDSx\Ldap\Server\PasswordModify\NewPassword\PasswordGenerator;
use FreeDSx\Ldap\Server\PasswordModify\NewPassword\PasswordReplacement;
use FreeDSx\Ldap\Server\PasswordModify\Target\TargetEntry;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyChangeGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Backend\Auth\FixedPasswordStorageSelector;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

use function str_repeat;
use function strlen;

final class PasswordReplacementTest extends TestCase
{
    use ServerContainerTrait;

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private PasswordStorageService $storage;

    private PasswordReplacement $subject;

    protected function setUp(): void
    {
        $this->storage = $this->fromContainer(
            PasswordStorageService::class,
            options: TestServerOptions::cheaplyHashed(),
        );
        $this->subject = $this->replacement();
    }

    public function test_a_supplied_password_is_encoded_and_nothing_is_generated(): void
    {
        $prepared = $this->subject->prepare(
            new PasswordModifyRequest(
                null,
                null,
                'new-secret',
            ),
            self::target(self::USER_DN),
            BindToken::fromDn(self::USER_DN),
        );

        self::assertSame(
            [
                null,
                true,
            ],
            [
                $prepared->generated,
                $this->storage->verify(
                    'new-secret',
                    $prepared->encoded,
                ),
            ],
        );
    }

    public function test_a_password_is_generated_when_none_is_supplied(): void
    {
        $prepared = $this->subject->prepare(
            new PasswordModifyRequest(
                null,
                null,
                null,
            ),
            self::target(self::USER_DN),
            BindToken::fromDn(self::USER_DN),
        );

        self::assertSame(
            [
                16,
                true,
            ],
            [
                strlen((string) $prepared->generated),
                $this->storage->verify(
                    (string) $prepared->generated,
                    $prepared->encoded,
                ),
            ],
        );
    }

    public function test_an_old_password_supplied_for_another_entry_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->prepare(
            new PasswordModifyRequest(
                self::USER_DN,
                '12345',
                'new-secret',
            ),
            self::target(
                self::USER_DN,
                isSelf: false,
            ),
            BindToken::fromDn('cn=admin,dc=foo,dc=bar'),
        );
    }

    public function test_a_wrong_old_password_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject->prepare(
            new PasswordModifyRequest(
                null,
                'wrong',
                'new-secret',
            ),
            self::target(self::USER_DN),
            BindToken::fromDn(self::USER_DN),
        );
    }

    public function test_a_node_password_shorter_than_a_node_secret_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionMessage('A node password must be at least 32 characters.');

        $this->subject->prepare(
            new PasswordModifyRequest(
                null,
                null,
                str_repeat(
                    'a',
                    31,
                ),
            ),
            self::target(
                'cn=edge1,' . ConfigDn::Nodes->value,
                isSelf: false,
            ),
            BindToken::fromDn('cn=admin,dc=foo,dc=bar'),
        );
    }

    /**
     * @return array<string, array{?string}>
     */
    public static function nodePasswordProvider(): array
    {
        return [
            'supplied' => [str_repeat(
                'a',
                32,
            )],
            'generated' => [null],
        ];
    }

    #[DataProvider('nodePasswordProvider')]
    public function test_a_node_password_over_an_unprotected_connection_is_refused(?string $newPassword): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONFIDENTIALITY_REQUIRED);

        $this->replacement(isProtected: false)->prepare(
            new PasswordModifyRequest(
                null,
                null,
                $newPassword,
            ),
            self::target(
                'cn=edge1,' . ConfigDn::Nodes->value,
                isSelf: false,
            ),
            BindToken::fromDn('cn=admin,dc=foo,dc=bar'),
        );
    }

    public function test_a_node_password_over_an_unprotected_connection_is_refused_before_its_old_one_is_checked(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONFIDENTIALITY_REQUIRED);

        $this->replacement(isProtected: false)->prepare(
            new PasswordModifyRequest(
                null,
                'wrong',
                null,
            ),
            self::target('cn=edge1,' . ConfigDn::Nodes->value),
            BindToken::fromDn('cn=edge1,' . ConfigDn::Nodes->value),
        );
    }

    public function test_a_user_password_over_an_unprotected_connection_is_readied(): void
    {
        $prepared = $this->replacement(isProtected: false)->prepare(
            new PasswordModifyRequest(
                null,
                null,
                'new-secret',
            ),
            self::target(self::USER_DN),
            BindToken::fromDn(self::USER_DN),
        );

        self::assertTrue($this->storage->verify(
            'new-secret',
            $prepared->encoded,
        ));
    }

    public function test_a_password_the_scram_scheme_cannot_hash_is_refused(): void
    {
        $scram = PasswordStorage::scramSha256(4096);
        $this->storage = new PasswordStorageService(
            $scram,
            new HashCostCeiling(
                new PasswordHashLimits(),
                $scram,
            ),
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->replacement()->prepare(
            new PasswordModifyRequest(
                null,
                null,
                "new\x07secret",
            ),
            self::target(self::USER_DN),
            BindToken::fromDn(self::USER_DN),
        );
    }

    private function replacement(bool $isProtected = true): PasswordReplacement
    {
        $backend = $this->createStub(ReadBackendInterface::class);

        return new PasswordReplacement(
            new FixedPasswordStorageSelector($this->storage),
            new PasswordGenerator(
                new PasswordPolicyResolver(
                    $backend,
                    new DefaultPolicySource($backend),
                ),
                512,
            ),
            $this->fromConnectionScope(PasswordPolicyChangeGuard::class),
            NodeFixture::confidentiality($isProtected),
        );
    }

    private static function target(
        string $dn,
        bool $isSelf = true,
    ): TargetEntry {
        return new TargetEntry(
            new Entry(
                new Dn($dn),
                new Attribute(
                    'userPassword',
                    '12345',
                ),
            ),
            $isSelf,
        );
    }
}
