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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordModify;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AdminLimitExceededException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use Tests\Support\FreeDSx\Ldap\Server\Backend\Auth\FixedPasswordStorageSelector;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\Routing\ReservedContextWriteGuard;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\Backend\Write\WriteRequestInterface;
use FreeDSx\Ldap\Server\Config\PasswordStorage;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\DefaultPolicySource;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\ManagerEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntries;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordModify\NewPassword\PasswordGenerator;
use FreeDSx\Ldap\Server\PasswordModify\NewPassword\PasswordReplacement;
use FreeDSx\Ldap\Server\PasswordModify\PasswordChangeWriter;
use FreeDSx\Ldap\Server\PasswordModify\PasswordModifyService;
use FreeDSx\Ldap\Server\PasswordModify\Target\NodeRotationAuthorizer;
use FreeDSx\Ldap\Server\PasswordModify\Target\TargetAuthorizer;
use FreeDSx\Ldap\Server\PasswordModify\Target\TargetLookup;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindFailureRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindSuccessRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeConstraintChain;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindOutcomeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyBindGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyChangeGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordChangeRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyContext;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordChangeRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\ManagerToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Backend\Auth\CountingPasswordStorageService;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Server\PasswordPolicy\RecordingBindStrategy;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

use function str_repeat;

final class PasswordModifyServiceTest extends TestCase
{
    use ServerContainerTrait;

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const USER_UUID = '11111111-1111-4111-8111-111111111111';

    private ReadBackendInterface&MockObject $backend;

    private BindNameResolverInterface&MockObject $resolver;

    private AccessControlInterface&MockObject $accessControl;

    private WriteHandlerInterface&MockObject $writeHandler;

    private PasswordPolicyContext $context;

    private Entry $userEntry;

    private BindToken $userToken;

    private RecordingBindStrategy $strategy;

    private PasswordModifyService $subject;

    protected function setUp(): void
    {
        $this->backend = $this->createMock(ReadBackendInterface::class);
        $this->resolver = $this->createMock(BindNameResolverInterface::class);
        $this->accessControl = $this->createMock(AccessControlInterface::class);
        $this->writeHandler = $this->createMock(WriteHandlerInterface::class);
        $this->context = new PasswordPolicyContext();
        $this->strategy = new RecordingBindStrategy($this->fromContainer(AccountStateEvaluator::class));

        $this->userEntry = new Entry(
            new Dn(self::USER_DN),
            new Attribute('userPassword', '12345'),
            new Attribute(
                'entryUUID',
                self::USER_UUID,
            ),
        );
        $this->userToken = BindToken::fromDn(
            self::USER_DN,
        );
        $options = TestServerOptions::cheaplyHashed();
        $options->getPasswordConfig()->setStorage(PasswordStorage::bcrypt(4));

        $passwordStorage = $this->fromContainer(
            PasswordStorageService::class,
            options: $options,
        );
        $this->subject = $this->service(
            null,
            $passwordStorage,
        );
    }

    public function test_a_password_modify_of_an_entry_the_server_owns_but_does_not_seed_is_refused(): void
    {
        $this->resolver
            ->method('resolve')
            ->willReturn(new Entry(
                new Dn('cn=server,cn=config'),
                new Attribute(
                    'userPassword',
                    '12345',
                ),
            ));
        $this->writeHandler
            ->expects(self::never())
            ->method('handle');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->change(
            new PasswordModifyRequest(
                'cn=server,cn=config',
                null,
                'reset123',
            ),
            ManagerToken::of(BindToken::fromDn(ConfigDn::Manager->value)),
            new ControlBag(),
        );
    }

    public function test_a_password_modify_of_a_seeded_entry_is_written(): void
    {
        $this->resolver
            ->method('resolve')
            ->willReturn(new Entry(
                ConfigDn::Manager->dn(),
                new Attribute(
                    'userPassword',
                    '12345',
                ),
            ));
        $this->writeHandler
            ->expects(self::once())
            ->method('handle');

        $this->subject->change(
            new PasswordModifyRequest(
                ConfigDn::Manager->value,
                null,
                'reset123',
            ),
            ManagerToken::of(BindToken::fromDn(ConfigDn::Manager->value)),
            new ControlBag(),
        );
    }

    public function test_self_change_returns_the_target_without_a_generated_password(): void
    {
        $this->backend
            ->method('get')
            ->willReturn($this->userEntry);

        $result = $this->subject->change(
            new PasswordModifyRequest(
                null,
                '12345',
                'newpass',
            ),
            $this->userToken,
            new ControlBag(),
        );

        self::assertSame(
            self::USER_DN,
            $result->targetDn->toString(),
        );
        self::assertNull($result->generatedPassword);
    }

    public function test_a_node_is_authorized_by_its_rotation_request_instead_of_as_an_ordinary_identity(): void
    {
        $this->backend
            ->expects(self::never())
            ->method('get');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->change(
            new PasswordModifyRequest(newPassword: 'a-new-node-secret-long-enough-for-a-node'),
            NodeFixture::token(NodeFixture::entry()),
            new ControlBag(),
        );
    }

    public function test_named_identity_is_resolved_via_the_identity_resolver(): void
    {
        $this->resolver
            ->expects(self::once())
            ->method('resolve')
            ->with(
                self::USER_DN,
                $this->backend,
            )
            ->willReturn($this->userEntry);

        $result = $this->subject->change(
            new PasswordModifyRequest(
                self::USER_DN,
                null,
                'reset123',
            ),
            BindToken::fromDn(
                'cn=admin,dc=foo,dc=bar',
            ),
            new ControlBag(),
        );

        self::assertSame(
            self::USER_DN,
            $result->targetDn->toString(),
        );
    }

    #[DataProvider('authzIdFormProvider')]
    public function test_a_named_identity_in_an_authorization_id_form_is_resolved_by_its_value(
        string $userIdentity,
        string $name,
    ): void {
        $this->resolver
            ->expects(self::once())
            ->method('resolve')
            ->with(
                $name,
                $this->backend,
            )
            ->willReturn($this->userEntry);

        $result = $this->subject->change(
            new PasswordModifyRequest(
                $userIdentity,
                null,
                'reset123',
            ),
            BindToken::fromDn(
                'cn=admin,dc=foo,dc=bar',
            ),
            new ControlBag(),
        );

        self::assertSame(
            self::USER_DN,
            $result->targetDn->toString(),
        );
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function authzIdFormProvider(): iterable
    {
        yield 'dn:' => ['dn:' . self::USER_DN, self::USER_DN];
        yield 'DN:' => ['DN:' . self::USER_DN, self::USER_DN];
        yield 'u:' => ['u:user', 'user'];
        yield 'U:' => ['U:user', 'user'];
    }

    public function test_missing_self_target_throws_no_such_object(): void
    {
        $this->backend
            ->method('get')
            ->willReturn(null);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::NO_SUCH_OBJECT);

        $this->subject->change(
            new PasswordModifyRequest(
                null,
                null,
                'newpass',
            ),
            $this->userToken,
            new ControlBag(),
        );
    }

    public function test_unresolvable_named_identity_throws_no_such_object(): void
    {
        $this->resolver
            ->method('resolve')
            ->willReturn(null);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::NO_SUCH_OBJECT);

        $this->subject->change(
            new PasswordModifyRequest(
                'cn=ghost,dc=foo,dc=bar',
                null,
                'newpass',
            ),
            $this->userToken,
            new ControlBag(),
        );
    }

    public function test_old_password_may_match_any_stored_value(): void
    {
        $this->backend
            ->method('get')
            ->willReturn(new Entry(
                new Dn(self::USER_DN),
                new Attribute('userPassword', 'first', '12345'),
            ));

        $result = $this->subject->change(
            new PasswordModifyRequest(
                null,
                '12345',
                'newpass',
            ),
            $this->userToken,
            new ControlBag(),
        );

        self::assertSame(
            self::USER_DN,
            $result->targetDn->toString(),
        );
    }

    public function test_wrong_old_password_throws_invalid_credentials(): void
    {
        $this->backend
            ->method('get')
            ->willReturn($this->userEntry);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject->change(
            new PasswordModifyRequest(
                null,
                'wrongpass',
                'newpass',
            ),
            $this->userToken,
            new ControlBag(),
        );
    }

    public function test_an_old_password_held_only_under_an_option_does_not_verify(): void
    {
        $this->backend
            ->method('get')
            ->willReturn(new Entry(
                new Dn(self::USER_DN),
                new Attribute(
                    'userPassword;x-tag',
                    '12345',
                ),
            ));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject->change(
            new PasswordModifyRequest(
                null,
                '12345',
                'newpass',
            ),
            $this->userToken,
            new ControlBag(),
        );
    }

    public function test_a_wrong_old_password_is_counted_under_a_lockout_policy(): void
    {
        $this->backend
            ->method('get')
            ->willReturn($this->userEntry);

        try {
            $this->subjectUnderPolicy(new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 3,
            )))->change(
                new PasswordModifyRequest(
                    null,
                    'wrongpass',
                    'newpass',
                ),
                $this->userToken,
                new ControlBag(),
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        }

        self::assertSame(
            [PasswordPolicyOid::NAME_PWD_FAILURE_TIME],
            self::attributeNames($this->strategy->recordedChanges->changes),
        );
    }

    public function test_a_locked_account_is_refused_before_its_old_password_is_verified(): void
    {
        $passwordStorage = new CountingPasswordStorageService(PasswordStorage::ssha());
        $this->backend
            ->method('get')
            ->willReturn(new Entry(
                new Dn(self::USER_DN),
                new Attribute(
                    'userPassword',
                    '12345',
                ),
                new Attribute(
                    'entryUUID',
                    self::USER_UUID,
                ),
                new Attribute(
                    PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                    PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
                ),
            ));

        try {
            $this->subjectUnderPolicy(passwordStorage: $passwordStorage)->change(
                new PasswordModifyRequest(
                    null,
                    '12345',
                    'newpass',
                ),
                $this->userToken,
                new ControlBag(),
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        }

        self::assertSame(
            0,
            $passwordStorage->verifications(),
        );
    }

    public function test_a_disabled_account_no_policy_governs_is_refused_before_its_old_password_is_verified(): void
    {
        $passwordStorage = new CountingPasswordStorageService(PasswordStorage::ssha());
        $this->backend
            ->method('get')
            ->willReturn(new Entry(
                new Dn(self::USER_DN),
                new Attribute(
                    'userPassword',
                    '12345',
                ),
                new Attribute(
                    'entryUUID',
                    self::USER_UUID,
                ),
                new Attribute(
                    PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                    PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
                ),
            ));

        try {
            $this->service(
                null,
                $passwordStorage,
            )->change(
                new PasswordModifyRequest(
                    null,
                    '12345',
                    'newpass',
                ),
                $this->userToken,
                new ControlBag(),
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        }

        self::assertSame(
            0,
            $passwordStorage->verifications(),
        );
    }

    public function test_a_disallowed_self_change_is_refused_before_its_old_password_is_verified(): void
    {
        $passwordStorage = new CountingPasswordStorageService(PasswordStorage::ssha());
        $this->backend
            ->method('get')
            ->willReturn($this->userEntry);

        try {
            $this->subjectUnderPolicy(
                new PasswordPolicy(change: new PasswordChangeRules(allowUserChange: false)),
                $passwordStorage,
            )->change(
                new PasswordModifyRequest(
                    null,
                    'wrongpass',
                    'newpass',
                ),
                $this->userToken,
                new ControlBag(),
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                $e->getCode(),
            );
        }

        self::assertSame(
            0,
            $passwordStorage->verifications(),
        );
    }

    public function test_the_old_password_is_verified_once_under_safe_modify(): void
    {
        $passwordStorage = new CountingPasswordStorageService(PasswordStorage::ssha());
        $this->backend
            ->method('get')
            ->willReturn($this->userEntry);

        $this->subjectUnderPolicy(
            new PasswordPolicy(change: new PasswordChangeRules(safeModify: true)),
            $passwordStorage,
        )->change(
            new PasswordModifyRequest(
                null,
                '12345',
                'a-fresh-password',
            ),
            $this->userToken,
            new ControlBag(),
        );

        self::assertSame(
            1,
            $passwordStorage->verifications(),
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function anotherUsersOldPassword(): array
    {
        return [
            'the right password' => ['12345'],
            'a wrong password' => ['guess'],
        ];
    }

    #[DataProvider('anotherUsersOldPassword')]
    public function test_another_users_old_password_is_refused_whatever_its_value(string $oldPassword): void
    {
        $this->resolver
            ->method('resolve')
            ->willReturn($this->userEntry);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->change(
            new PasswordModifyRequest(
                self::USER_DN,
                $oldPassword,
                'newpass',
            ),
            BindToken::fromDn('cn=admin,dc=foo,dc=bar'),
            new ControlBag(),
        );
    }

    public function test_must_change_identity_is_refused_before_the_target_is_authorized_or_reported_missing(): void
    {
        $this->resolver
            ->method('resolve')
            ->willReturn(null);
        $this->accessControl
            ->expects(self::never())
            ->method('authorizeModify');
        $token = BindToken::fromDn('cn=other,dc=foo,dc=bar');
        $token->markMustChangePassword();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->change(
            new PasswordModifyRequest(
                'cn=ghost,dc=foo,dc=bar',
                'guess',
                'newpass',
            ),
            $token,
            new ControlBag(),
        );
    }

    public function test_access_control_denial_propagates(): void
    {
        $this->backend
            ->method('get')
            ->willReturn($this->userEntry);
        $this->accessControl
            ->method('authorizeModify')
            ->willThrowException(new OperationException(
                'Access denied.',
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            ));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->change(
            new PasswordModifyRequest(
                null,
                null,
                'newpass',
            ),
            $this->userToken,
            new ControlBag(),
        );
    }

    public function test_absent_new_password_is_server_generated(): void
    {
        $this->backend
            ->method('get')
            ->willReturn($this->userEntry);

        $result = $this->subject->change(
            new PasswordModifyRequest(
                null,
                null,
                null,
            ),
            $this->userToken,
            new ControlBag(),
        );

        self::assertNotNull($result->generatedPassword);
        self::assertSame(
            16,
            strlen($result->generatedPassword),
        );
    }

    public function test_a_node_is_generated_a_secret_at_the_node_secret_length(): void
    {
        $this->targetingNode();

        $result = $this->subject->change(
            new PasswordModifyRequest(
                self::nodeDn(),
                null,
                null,
            ),
            BindToken::fromDn('cn=admin,dc=foo,dc=bar'),
            new ControlBag(),
        );

        self::assertSame(
            64,
            strlen((string) $result->generatedPassword),
        );
    }

    public function test_the_new_password_is_written_as_one_the_server_hashed_itself(): void
    {
        $this->targetingNode();
        $context = null;
        $this->writeHandler
            ->method('handle')
            ->willReturnCallback(function (
                WriteRequestInterface $request,
                WriteContext $written,
            ) use (&$context): void {
                $context = $written;
            });

        $this->subject->change(
            new PasswordModifyRequest(
                self::nodeDn(),
                null,
                null,
            ),
            BindToken::fromDn('cn=admin,dc=foo,dc=bar'),
            new ControlBag(),
        );

        self::assertInstanceOf(
            WriteContext::class,
            $context,
        );
        self::assertTrue($context->storesServerHashedPassword());
    }

    public function test_a_node_password_shorter_than_a_node_secret_is_refused_without_a_write(): void
    {
        $this->targetingNode();
        $this->writeHandler
            ->expects(self::never())
            ->method('handle');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('A node password must be at least 32 characters.');

        $this->subject->change(
            new PasswordModifyRequest(
                self::nodeDn(),
                null,
                str_repeat(
                    'a',
                    31,
                ),
            ),
            BindToken::fromDn('cn=admin,dc=foo,dc=bar'),
            new ControlBag(),
        );
    }

    public function test_an_empty_new_password_is_refused_without_a_write(): void
    {
        $this->backend
            ->method('get')
            ->willReturn($this->userEntry);
        $this->writeHandler
            ->expects(self::never())
            ->method('handle');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('The new password is empty.');

        $this->subject->change(
            new PasswordModifyRequest(
                null,
                '12345',
                '',
            ),
            $this->userToken,
            new ControlBag(),
        );
    }

    public function test_a_new_password_over_the_length_limit_is_refused_without_a_write(): void
    {
        $this->backend
            ->method('get')
            ->willReturn($this->userEntry);
        $this->writeHandler
            ->expects(self::never())
            ->method('handle');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('The new password is longer than the configured hash limits allow.');

        $this->subject->change(
            new PasswordModifyRequest(
                null,
                '12345',
                str_repeat(
                    'a',
                    513,
                ),
            ),
            $this->userToken,
            new ControlBag(),
        );
    }

    public function test_a_new_password_holding_a_nul_byte_is_refused_under_bcrypt_without_a_write(): void
    {
        $this->backend
            ->method('get')
            ->willReturn($this->userEntry);
        $this->writeHandler
            ->expects(self::never())
            ->method('handle');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('The configured hash scheme cannot hash the new password in full.');

        $this->subject->change(
            new PasswordModifyRequest(
                null,
                '12345',
                "new\0password",
            ),
            $this->userToken,
            new ControlBag(),
        );
    }

    public function test_a_new_password_over_72_bytes_is_refused_under_bcrypt_without_a_write(): void
    {
        $this->backend
            ->method('get')
            ->willReturn($this->userEntry);
        $this->writeHandler
            ->expects(self::never())
            ->method('handle');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('The configured hash scheme cannot hash the new password in full.');

        $this->subject->change(
            new PasswordModifyRequest(
                null,
                '12345',
                str_repeat(
                    'a',
                    73,
                ),
            ),
            $this->userToken,
            new ControlBag(),
        );
    }

    public function test_a_new_password_of_72_bytes_is_written_under_bcrypt(): void
    {
        $this->backend
            ->method('get')
            ->willReturn($this->userEntry);
        $this->writeHandler
            ->expects(self::once())
            ->method('handle');

        $this->subject->change(
            new PasswordModifyRequest(
                null,
                '12345',
                str_repeat(
                    'a',
                    72,
                ),
            ),
            $this->userToken,
            new ControlBag(),
        );
    }

    public function test_must_change_identity_cannot_target_another_entry(): void
    {
        $this->resolver
            ->method('resolve')
            ->willReturn($this->userEntry);

        $token = BindToken::fromDn(
            'cn=other,dc=foo,dc=bar',
        );
        $token->markMustChangePassword();

        try {
            $this->subject->change(
                new PasswordModifyRequest(
                    self::USER_DN,
                    null,
                    'newpass',
                ),
                $token,
                new ControlBag(),
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::UNWILLING_TO_PERFORM,
                $e->getCode(),
            );
        }

        self::assertSame(
            PwdPolicyError::CHANGE_AFTER_RESET,
            $this->context->getOutcome()?->errorCode,
        );
    }

    public function test_an_ambiguous_target_answers_as_forbidden_when_the_identity_holds_no_rights(): void
    {
        $this->resolver
            ->method('resolve')
            ->willThrowException(new OperationException(
                'Ambiguous identity: multiple entries match on the "uid" attribute.',
                ResultCode::OTHER,
            ));
        $this->accessControl
            ->method('authorizeModify')
            ->willThrowException(new OperationException(
                'Access denied.',
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            ));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->change(
            new PasswordModifyRequest(
                'dup',
                null,
                'newpass',
            ),
            $this->userToken,
            new ControlBag(),
        );
    }

    public function test_an_ambiguous_target_is_reported_to_an_identity_allowed_to_change_it(): void
    {
        $this->resolver
            ->method('resolve')
            ->willThrowException(new OperationException(
                'Ambiguous identity: multiple entries match on the "uid" attribute.',
                ResultCode::OTHER,
            ));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::OTHER);

        $this->subject->change(
            new PasswordModifyRequest(
                'dup',
                null,
                'newpass',
            ),
            $this->userToken,
            new ControlBag(),
        );
    }

    public function test_a_lookup_limit_is_reported_to_an_identity_allowed_to_change_the_target(): void
    {
        $this->resolver
            ->method('resolve')
            ->willThrowException(new OperationException(
                'Administrative limit exceeded.',
                ResultCode::ADMIN_LIMIT_EXCEEDED,
            ));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $this->subject->change(
            new PasswordModifyRequest(
                'user',
                null,
                'newpass',
            ),
            $this->userToken,
            new ControlBag(),
        );
    }

    public function test_a_lookup_failure_outside_operation_errors_answers_as_forbidden_without_rights(): void
    {
        $this->resolver
            ->method('resolve')
            ->willThrowException(new AdminLimitExceededException('Administrative limit exceeded.'));
        $this->accessControl
            ->method('authorizeModify')
            ->willThrowException(new OperationException(
                'Access denied.',
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            ));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->change(
            new PasswordModifyRequest(
                'user',
                null,
                'newpass',
            ),
            $this->userToken,
            new ControlBag(),
        );
    }

    public function test_a_lookup_failure_outside_operation_errors_is_reported_to_an_identity_allowed_to_change_it(): void
    {
        $this->resolver
            ->method('resolve')
            ->willThrowException(new AdminLimitExceededException('Administrative limit exceeded.'));

        $this->expectException(AdminLimitExceededException::class);
        $this->expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $this->subject->change(
            new PasswordModifyRequest(
                'user',
                null,
                'newpass',
            ),
            $this->userToken,
            new ControlBag(),
        );
    }

    public function test_a_failed_read_of_the_own_entry_is_reported_as_it_is(): void
    {
        $this->backend
            ->method('get')
            ->willThrowException(new StorageIoException('Reading the entry failed.'));
        $this->accessControl
            ->method('authorizeModify')
            ->willThrowException(new OperationException(
                'Access denied.',
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            ));

        $this->expectException(StorageIoException::class);
        $this->expectExceptionCode(ResultCode::UNAVAILABLE);

        $this->subject->change(
            new PasswordModifyRequest(
                null,
                '12345',
                'newpass',
            ),
            $this->userToken,
            new ControlBag(),
        );
    }

    public function test_an_empty_user_identity_reads_the_own_entry(): void
    {
        $this->backend
            ->method('get')
            ->willThrowException(new StorageIoException('Reading the entry failed.'));
        $this->accessControl
            ->method('authorizeModify')
            ->willThrowException(new OperationException(
                'Access denied.',
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            ));

        $this->expectException(StorageIoException::class);
        $this->expectExceptionCode(ResultCode::UNAVAILABLE);

        $this->subject->change(
            new PasswordModifyRequest(
                '',
                '12345',
                'newpass',
            ),
            $this->userToken,
            new ControlBag(),
        );
    }

    public function test_a_failed_read_of_the_own_entry_is_reported_to_a_must_change_identity_as_it_is(): void
    {
        $this->backend
            ->method('get')
            ->willThrowException(new StorageIoException('Reading the entry failed.'));
        $this->userToken->markMustChangePassword();

        $this->expectException(StorageIoException::class);
        $this->expectExceptionCode(ResultCode::UNAVAILABLE);

        $this->subject->change(
            new PasswordModifyRequest(
                null,
                '12345',
                'newpass',
            ),
            $this->userToken,
            new ControlBag(),
        );
    }

    public function test_an_ambiguous_target_is_refused_to_a_must_change_identity_as_any_other_entry_is(): void
    {
        $this->resolver
            ->method('resolve')
            ->willThrowException(new OperationException(
                'Ambiguous identity: multiple entries match on the "uid" attribute.',
                ResultCode::OTHER,
            ));
        $this->userToken->markMustChangePassword();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->change(
            new PasswordModifyRequest(
                'dup',
                null,
                'newpass',
            ),
            $this->userToken,
            new ControlBag(),
        );
    }

    public function test_a_missing_target_answers_as_forbidden_when_the_identity_holds_no_rights(): void
    {
        $this->resolver
            ->method('resolve')
            ->willReturn(null);
        $this->accessControl
            ->method('authorizeModify')
            ->willThrowException(new OperationException(
                'Access denied.',
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            ));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->change(
            new PasswordModifyRequest(
                'cn=ghost,dc=foo,dc=bar',
                null,
                'newpass',
            ),
            $this->userToken,
            new ControlBag(),
        );
    }

    public function test_a_target_that_resolved_to_nothing_is_authorized_against_the_root(): void
    {
        $this->resolver
            ->method('resolve')
            ->willReturn(null);
        $this->accessControl
            ->expects(self::once())
            ->method('authorizeModify')
            ->with(
                $this->userToken,
                self::callback(static fn(Dn $dn): bool => $dn->toString() === ''),
                ['userPassword'],
            );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::NO_SUCH_OBJECT);

        $this->subject->change(
            new PasswordModifyRequest(
                'cn=ghost,dc=foo,dc=bar',
                null,
                'newpass',
            ),
            $this->userToken,
            new ControlBag(),
        );
    }

    public function test_must_change_self_change_clears_the_session_flag(): void
    {
        $this->backend
            ->method('get')
            ->willReturn($this->userEntry);

        $token = BindToken::fromDn(
            self::USER_DN,
        );
        $token->markMustChangePassword();

        $this->subject->change(
            new PasswordModifyRequest(
                null,
                '12345',
                'newpass',
            ),
            $token,
            new ControlBag(),
        );

        self::assertFalse(
            $token->mustChangePassword(),
            'A successful self-change must lift the session must-change restriction.',
        );
    }

    public function test_the_policys_bookkeeping_is_written_as_system_changes(): void
    {
        $written = null;
        $this->backend
            ->method('get')
            ->willReturn($this->userEntry);
        $this->writeHandler
            ->method('handle')
            ->willReturnCallback(function (WriteRequestInterface $request) use (&$written): void {
                $written = $request;
            });

        $this->subjectUnderPolicy()->change(
            new PasswordModifyRequest(
                null,
                '12345',
                'newpass',
            ),
            $this->userToken,
            new ControlBag(),
        );

        self::assertInstanceOf(
            UpdateCommand::class,
            $written,
        );
        self::assertSame(
            ['userPassword'],
            self::attributeNames($written->changes),
        );
        self::assertContains(
            PasswordPolicyOid::NAME_PWD_CHANGED_TIME,
            self::attributeNames($written->systemChanges),
        );
    }

    private function subjectUnderPolicy(
        PasswordPolicy $policy = new PasswordPolicy(),
        ?PasswordStorageService $passwordStorage = null,
    ): PasswordModifyService {
        return $this->service(
            $policy,
            $passwordStorage ?? $this->fromContainer(
                PasswordStorageService::class,
                options: TestServerOptions::cheaplyHashed(),
            ),
        );
    }

    /**
     * @param ?PasswordPolicy $policy The policy governing every entry, or null for none.
     */
    private function service(
        ?PasswordPolicy $policy,
        PasswordStorageService $passwordStorage,
    ): PasswordModifyService {
        $eventLogger = new EventLogger(
            null,
            EventLogPolicy::all(),
        );
        $policies = new PasswordPolicyResolver(
            $this->backend,
            new DefaultPolicySource(
                $this->createStub(ReadBackendInterface::class),
                $policy,
            ),
        );
        $changeGuard = new PasswordPolicyChangeGuard(
            $this->fromContainer(PasswordChangeConstraintChain::class),
            $this->fromContainer(PasswordChangeRecorder::class),
            $policies,
            $this->context,
            $eventLogger,
            $passwordStorage,
            new PasswordPolicyBindGuard(
                $this->fromContainer(BindFailureRecorder::class),
                $this->fromContainer(BindSuccessRecorder::class),
                $this->strategy,
                new BindOutcomeReporter(
                    $this->context,
                    $eventLogger,
                    new AccountChangeReporter($eventLogger),
                ),
                new RecordingSleeper(),
                $this->fromContainer(AccountStateEvaluator::class),
            ),
        );

        return new PasswordModifyService(
            new TargetAuthorizer(
                new TargetLookup(
                    $this->backend,
                    $this->resolver,
                ),
                $this->accessControl,
                self::reservedContexts(),
                $changeGuard,
                $this->fromContainer(AttributeTypeSpelling::class),
            ),
            new NodeRotationAuthorizer(
                $this->createMock(ReadEntryInterface::class),
                NodeFixture::confidentiality(),
                $passwordStorage,
            ),
            new PasswordReplacement(
                new FixedPasswordStorageSelector($passwordStorage),
                new PasswordGenerator(
                    $policies,
                    512,
                ),
                $changeGuard,
                NodeFixture::confidentiality(),
            ),
            new PasswordChangeWriter(
                $this->writeHandler,
                new AccountChangeReporter(new EventLogger(null)),
                $changeGuard,
            ),
        );
    }

    /**
     * @param Change[] $changes
     * @return list<string>
     */
    private static function attributeNames(array $changes): array
    {
        return array_values(array_map(
            static fn(Change $change): string => $change->getAttribute()->getName(),
            $changes,
        ));
    }

    private static function reservedContexts(): ReservedContextWriteGuard
    {
        return new ReservedContextWriteGuard(
            NamingContextRegistry::forServer(),
            new SeededEntries([new ManagerEntry()]),
        );
    }

    private function targetingNode(): void
    {
        $this->resolver
            ->method('resolve')
            ->willReturn(new Entry(
                new Dn(self::nodeDn()),
                new Attribute(
                    'userPassword',
                    'a-stored-node-secret',
                ),
            ));
    }

    private static function nodeDn(): string
    {
        return 'cn=edge1,' . ConfigDn::Nodes->value;
    }
}
