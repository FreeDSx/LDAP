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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Write;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\StorageReadBackend;
use FreeDSx\Ldap\Server\Backend\Write\Command\AddCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\DeleteCommand;
use FreeDSx\Ldap\Server\Backend\Write\PasswordPolicyWriteHandler;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\Backend\Write\WriteOperationDispatcher;
use FreeDSx\Ldap\Server\Backend\Write\WriteRequestInterface;
use FreeDSx\Ldap\Server\Config\Stored\PasswordSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\DefaultPolicySource;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeConstraintChain;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyBindGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyChangeGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\HistoryEntry;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordChangeRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyContext;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordChangeRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordQualityRules;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Socket\Socket;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Schema\FixedSchemaSource;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class PasswordPolicyWriteHandlerTest extends TestCase
{
    use ServerContainerTrait;

    private const NOW = '2026-05-20T12:00:00Z';

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private FrozenClock $clock;

    private StorageReadBackend $backend;

    private PasswordStorageService $passwordStorage;

    private PasswordPolicyContext $context;

    protected function setUp(): void
    {
        $this->clock = FrozenClock::fromString(self::NOW);
        $this->context = new PasswordPolicyContext();
    }

    public function test_a_modification_not_touching_user_password_passes_straight_through(): void
    {
        $handler = $this->handler(new PasswordPolicy());

        $handler->handle(
            new UpdateCommand(
                new Dn(self::USER_DN),
                [Change::replace('description', 'hello')],
            ),
            $this->writeContext(),
        );

        $entry = $this->backend->get(new Dn(self::USER_DN));
        self::assertNotNull($entry);
        self::assertSame(
            'hello',
            $entry->get('description')?->firstValue(),
        );
        self::assertNull($entry->get(PasswordPolicyOid::NAME_PWD_CHANGED_TIME));
    }

    public function test_a_command_that_sets_no_password_passes_straight_through(): void
    {
        $handler = $this->handler(new PasswordPolicy());

        $handler->handle(
            new DeleteCommand(new Dn(self::USER_DN)),
            $this->writeContext(),
        );

        self::assertNull($this->backend->get(new Dn(self::USER_DN)));
    }

    public function test_allowed_change_writes_password_and_bookkeeping(): void
    {
        $handler = $this->handler(new PasswordPolicy(
            quality: new PasswordQualityRules(inHistory: 3),
        ));

        $handler->handle(
            new UpdateCommand(
                new Dn(self::USER_DN),
                [Change::replace('userPassword', 'a-fresh-password')],
            ),
            $this->writeContext(),
        );

        $entry = $this->backend->get(new Dn(self::USER_DN));
        self::assertNotNull($entry);
        self::assertTrue($this->passwordStorage->verify(
            'a-fresh-password',
            $entry->get('userPassword')?->firstValue() ?? '',
        ));
        self::assertNotNull($entry->get(PasswordPolicyOid::NAME_PWD_CHANGED_TIME));
        self::assertNotNull($entry->get(PasswordPolicyOid::NAME_PWD_HISTORY));
    }

    public function test_a_password_change_and_its_bookkeeping_are_dispatched_as_one_command(): void
    {
        $dispatched = [];
        $writes = $this->createMock(WriteHandlerInterface::class);
        $writes->expects($this->once())
            ->method('handle')
            ->willReturnCallback(static function (WriteRequestInterface $request) use (&$dispatched): void {
                $dispatched[] = $request;
            });

        $handler = $this->handler(
            new PasswordPolicy(quality: new PasswordQualityRules(inHistory: 3)),
            writes: $writes,
        );

        $handler->handle(
            new UpdateCommand(
                new Dn(self::USER_DN),
                [Change::replace('userPassword', 'a-fresh-password')],
            ),
            $this->writeContext(),
        );

        $command = $dispatched[0] ?? null;
        self::assertInstanceOf(
            UpdateCommand::class,
            $command,
        );
        self::assertSame(
            [
                PasswordPolicyOid::NAME_PWD_CHANGED_TIME,
                PasswordPolicyOid::NAME_PWD_HISTORY,
            ],
            array_map(
                static fn(Change $change): string => $change->getAttribute()->getName(),
                $command->systemChanges,
            ),
            'The policy state must ride the same command as the password it governs.',
        );
    }

    public function test_reused_password_is_rejected_and_password_left_unchanged(): void
    {
        $handler = $this->handler(
            new PasswordPolicy(quality: new PasswordQualityRules(inHistory: 5)),
            [PasswordPolicyOid::NAME_PWD_HISTORY => $this->historyValue('previous-pass')],
        );

        try {
            $handler->handle(
                new UpdateCommand(
                    new Dn(self::USER_DN),
                    [Change::replace('userPassword', 'previous-pass')],
                ),
                $this->writeContext(),
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::CONSTRAINT_VIOLATION,
                $e->getCode(),
            );
        }

        self::assertSame(
            PwdPolicyError::PASSWORD_IN_HISTORY,
            $this->context->getOutcome()?->errorCode,
        );
        self::assertSame(
            'original-pass',
            $this->backend->get(new Dn(self::USER_DN))?->get('userPassword')?->firstValue(),
            'A rejected change must not modify the stored password.',
        );
    }

    public function test_a_user_bound_by_another_name_is_held_to_history_on_their_own_change(): void
    {
        $handler = $this->handler(
            new PasswordPolicy(quality: new PasswordQualityRules(inHistory: 5)),
            [PasswordPolicyOid::NAME_PWD_HISTORY => $this->historyValue('previous-pass')],
        );

        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $handler->handle(
            new UpdateCommand(
                new Dn(self::USER_DN),
                [Change::replace(
                    'userPassword',
                    'previous-pass',
                )],
            ),
            $this->writeContext($this->tokenBoundAs('user')),
        );
    }

    public function test_a_user_bound_by_another_name_satisfies_a_reset_with_their_own_change(): void
    {
        $handler = $this->handler(
            new PasswordPolicy(change: new PasswordChangeRules(mustChange: true)),
            [PasswordPolicyOid::NAME_PWD_RESET => 'TRUE'],
        );
        $token = $this->tokenBoundAs('user');
        $token->markMustChangePassword();

        $handler->handle(
            new UpdateCommand(
                new Dn(self::USER_DN),
                [Change::replace(
                    'userPassword',
                    'a-fresh-password',
                )],
            ),
            $this->writeContext($token),
        );

        self::assertFalse($token->mustChangePassword());
        self::assertNull($this->backend->get(new Dn(self::USER_DN))?->get(PasswordPolicyOid::NAME_PWD_RESET));
    }

    public function test_a_weak_value_tacked_on_after_a_valid_one_is_rejected(): void
    {
        $handler = $this->handler(new PasswordPolicy(
            quality: new PasswordQualityRules(minLength: 8),
        ));

        try {
            $handler->handle(
                new UpdateCommand(
                    new Dn(self::USER_DN),
                    [Change::replace('userPassword', 'a-strong-password', 'weak')],
                ),
                $this->writeContext(),
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::CONSTRAINT_VIOLATION,
                $e->getCode(),
            );
        }

        self::assertSame(
            PwdPolicyError::PASSWORD_TOO_SHORT,
            $this->context->getOutcome()?->errorCode,
        );
        self::assertSame(
            'original-pass',
            $this->backend->get(new Dn(self::USER_DN))?->get('userPassword')?->firstValue(),
            'A rejected multi-value set must leave the stored password untouched.',
        );
    }

    /**
     * draft-behera-11 §8.2.7 retains the password being replaced, so a multi-valued set records what it superseded.
     */
    public function test_multi_value_set_records_the_replaced_values_in_history(): void
    {
        $options = TestServerOptions::cheaplyHashed();
        $options->getInitialSettings()->setPasswords(new PasswordSettings(maxPasswordValues: 2));
        $options->getSchemaConfig()->addSource(FixedSchemaSource::withAttributeTypes(new AttributeType(
            oid: AttributeTypeOid::OID_USER_PASSWORD,
            names: [AttributeTypeOid::NAME_USER_PASSWORD],
            extensions: [AttributeType::EXTENSION_MAX_VALUES => ['2']],
        )));
        $handler = $this->handler(
            new PasswordPolicy(
                quality: new PasswordQualityRules(inHistory: 5),
            ),
            options: $options,
        );

        $handler->handle(
            new UpdateCommand(
                new Dn(self::USER_DN),
                [Change::replace('userPassword', 'first-new-pass', 'second-new-pass')],
            ),
            $this->writeContext(),
        );

        $entry = $this->backend->get(new Dn(self::USER_DN));
        self::assertNotNull($entry);
        $stored = array_map(
            static fn(string $value): string => HistoryEntry::decode($value)->data,
            $entry->get(PasswordPolicyOid::NAME_PWD_HISTORY)?->getValues() ?? [],
        );
        self::assertSame(
            ['original-pass'],
            $stored,
        );
    }

    /**
     * The new values are not in history, so §8.2.6's current-password clause is what stops either being reused.
     */
    public function test_a_value_just_set_cannot_be_set_again(): void
    {
        $handler = $this->handler(new PasswordPolicy(
            quality: new PasswordQualityRules(inHistory: 5),
        ));
        $handler->handle(
            new UpdateCommand(
                new Dn(self::USER_DN),
                [Change::replace('userPassword', 'first-new-pass')],
            ),
            $this->writeContext(),
        );

        $this->expectException(OperationException::class);
        $handler->handle(
            new UpdateCommand(
                new Dn(self::USER_DN),
                [Change::replace('userPassword', 'first-new-pass')],
            ),
            $this->writeContext(),
        );
    }

    public function test_safe_modify_is_satisfied_by_delete_old_add_new(): void
    {
        $handler = $this->handler(new PasswordPolicy(
            change: new PasswordChangeRules(safeModify: true),
        ));

        $handler->handle(
            new UpdateCommand(
                new Dn(self::USER_DN),
                [
                    Change::delete('userPassword', 'original-pass'),
                    Change::add('userPassword', 'a-fresh-password'),
                ],
            ),
            $this->writeContext(),
        );

        $values = $this->backend->get(new Dn(self::USER_DN))?->get('userPassword')?->getValues() ?? [];
        self::assertCount(
            1,
            $values,
        );
        self::assertTrue($this->passwordStorage->verify(
            'a-fresh-password',
            $values[0],
        ));
    }

    public function test_safe_modify_rejects_a_replace_without_the_old_password(): void
    {
        $handler = $this->handler(new PasswordPolicy(
            change: new PasswordChangeRules(safeModify: true),
        ));

        try {
            $handler->handle(
                new UpdateCommand(
                    new Dn(self::USER_DN),
                    [Change::replace('userPassword', 'a-fresh-password')],
                ),
                $this->writeContext(),
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                $e->getCode(),
            );
        }

        self::assertSame(
            PwdPolicyError::MUST_SUPPLY_OLD_PASSWORD,
            $this->context->getOutcome()?->errorCode,
        );
    }

    public function test_a_wrong_self_password_delete_is_counted_as_a_failed_authentication(): void
    {
        $handler = $this->handler($this->lockoutPolicy());

        $this->assertNoSuchAttribute(
            $handler,
            $this->passwordDelete('wrong-guess'),
        );

        self::assertCount(
            1,
            $this->failureTimes(),
        );
    }

    public function test_a_wrong_self_password_delete_beside_a_new_password_is_counted_without_safe_modify(): void
    {
        $handler = $this->handler($this->lockoutPolicy());

        $this->assertNoSuchAttribute(
            $handler,
            $this->modify(
                Change::delete(
                    'userPassword',
                    'wrong-guess',
                ),
                Change::add(
                    'userPassword',
                    'brand-new-pass',
                ),
            ),
        );

        self::assertCount(
            1,
            $this->failureTimes(),
        );
    }

    public function test_a_wrong_self_password_delete_behind_a_change_refused_first_is_not_counted(): void
    {
        $handler = $this->handler($this->lockoutPolicy());

        $this->assertNoSuchAttribute(
            $handler,
            $this->modify(
                Change::delete(
                    'description',
                    'absent',
                ),
                Change::delete(
                    'userPassword',
                    'wrong-guess',
                ),
            ),
        );

        self::assertSame(
            [],
            $this->failureTimes(),
        );
    }

    public function test_a_wrong_password_delete_by_another_identity_is_not_counted(): void
    {
        $handler = $this->handler($this->lockoutPolicy());

        $this->assertNoSuchAttribute(
            $handler,
            $this->passwordDelete('wrong-guess'),
            BindToken::fromDn('cn=admin,dc=foo,dc=bar'),
        );

        self::assertSame(
            [],
            $this->failureTimes(),
        );
    }

    public function test_a_self_password_delete_naming_the_password_is_written_without_a_failure(): void
    {
        $handler = $this->handler($this->lockoutPolicy());

        $handler->handle(
            $this->passwordDelete('original-pass'),
            $this->writeContext(),
        );

        $entry = $this->backend->get(new Dn(self::USER_DN));
        self::assertNull($entry?->get('userPassword'));
        self::assertSame(
            [],
            $this->failureTimes(),
        );
    }

    public function test_a_locked_account_is_refused_before_its_self_password_delete_is_written(): void
    {
        $writes = $this->createMock(WriteHandlerInterface::class);
        $writes->expects($this->never())
            ->method('handle');
        $handler = $this->handler(
            new PasswordPolicy(),
            [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
            writes: $writes,
        );

        try {
            $handler->handle(
                $this->passwordDelete('original-pass'),
                $this->writeContext(),
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        }
    }

    public function test_a_removed_password_cannot_be_set_again_straight_after(): void
    {
        $handler = $this->handler(new PasswordPolicy(
            quality: new PasswordQualityRules(inHistory: 5),
        ));
        $handler->handle(
            $this->modify(Change::reset('userPassword')),
            $this->writeContext(),
        );

        try {
            $handler->handle(
                $this->modify(Change::add(
                    'userPassword',
                    'original-pass',
                )),
                $this->writeContext(),
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::CONSTRAINT_VIOLATION,
                $e->getCode(),
            );
        }

        self::assertSame(
            PwdPolicyError::PASSWORD_IN_HISTORY,
            $this->context->getOutcome()?->errorCode,
        );
    }

    public function test_a_password_removal_and_its_history_are_dispatched_as_one_command(): void
    {
        $dispatched = [];
        $writes = $this->createMock(WriteHandlerInterface::class);
        $writes->expects($this->once())
            ->method('handle')
            ->willReturnCallback(static function (WriteRequestInterface $request) use (&$dispatched): void {
                $dispatched[] = $request;
            });
        $handler = $this->handler(
            new PasswordPolicy(quality: new PasswordQualityRules(inHistory: 3)),
            writes: $writes,
        );

        $handler->handle(
            $this->modify(Change::replace('userPassword')),
            $this->writeContext(BindToken::fromDn('cn=admin,dc=foo,dc=bar')),
        );

        $command = $dispatched[0] ?? null;
        self::assertInstanceOf(
            UpdateCommand::class,
            $command,
        );
        self::assertSame(
            [PasswordPolicyOid::NAME_PWD_HISTORY],
            array_map(
                static fn(Change $change): string => $change->getAttribute()->getName(),
                $command->systemChanges,
            ),
        );
    }

    public function test_a_self_password_delete_by_value_records_the_removed_password_in_history(): void
    {
        $handler = $this->handler(new PasswordPolicy(
            quality: new PasswordQualityRules(inHistory: 5),
        ));

        $handler->handle(
            $this->passwordDelete('original-pass'),
            $this->writeContext(),
        );

        self::assertSame(
            ['original-pass'],
            $this->historyData(),
        );
    }

    public function test_a_refused_password_delete_records_no_history(): void
    {
        $handler = $this->handler(new PasswordPolicy(
            quality: new PasswordQualityRules(inHistory: 5),
        ));

        $this->assertNoSuchAttribute(
            $handler,
            $this->passwordDelete('wrong-guess'),
        );

        self::assertSame(
            [],
            $this->historyData(),
        );
    }

    public function test_without_a_policy_it_writes_without_bookkeeping(): void
    {
        $handler = $this->handler(null);

        $handler->handle(
            new UpdateCommand(
                new Dn(self::USER_DN),
                [Change::replace('userPassword', 'a-fresh-password')],
            ),
            $this->writeContext(),
        );

        $entry = $this->backend->get(new Dn(self::USER_DN));
        self::assertNotNull($entry);
        self::assertTrue($this->passwordStorage->verify(
            'a-fresh-password',
            $entry->get('userPassword')?->firstValue() ?? '',
        ));
        self::assertNull($entry->get(PasswordPolicyOid::NAME_PWD_CHANGED_TIME));
    }

    public function test_an_add_stamps_its_bookkeeping_under_an_enforcing_schema(): void
    {
        $handler = $this->handler(
            policy: new PasswordPolicy(quality: new PasswordQualityRules(inHistory: 3)),
            options: TestServerOptions::defaults(),
        );
        $dn = new Dn('cn=new,dc=foo,dc=bar');

        $handler->handle(
            new AddCommand(Entry::fromArray(
                $dn->toString(),
                [
                    'objectClass' => ['inetOrgPerson'],
                    'cn' => ['new'],
                    'sn' => ['New'],
                    'userPassword' => ['a-fresh-password'],
                ],
            )),
            $this->writeContext(),
        );

        $entry = $this->backend->get($dn);
        self::assertNotNull($entry);
        self::assertNotNull($entry->get(PasswordPolicyOid::NAME_PWD_CHANGED_TIME));
    }

    /**
     * @param array<string, string> $userAttrs
     * @param ?WriteHandlerInterface $writes Replaces the real pipeline when a test inspects what was dispatched.
     */
    private function handler(
        ?PasswordPolicy $policy,
        array $userAttrs = [],
        ?ServerOptions $options = null,
        ?WriteHandlerInterface $writes = null,
    ): PasswordPolicyWriteHandler {
        $options ??= TestServerOptions::cheaplyHashed();
        $container = $this->containerFor(
            EntryFixture::inMemoryStorage(
                Entry::fromArray(
                    'dc=foo,dc=bar',
                    [
                        'objectClass' => ['domain'],
                        'dc' => ['foo'],
                    ],
                ),
                Entry::fromArray(
                    self::USER_DN,
                    [
                        'objectClass' => ['inetOrgPerson'],
                        'cn' => ['user'],
                        'sn' => ['User'],
                        'userPassword' => ['original-pass'],
                    ] + $userAttrs,
                ),
            ),
            $options,
        );
        $this->backend = $container->get(StorageReadBackend::class);
        $this->passwordStorage = $container->get(PasswordStorageService::class);
        $writes ??= $container->get(WriteOperationDispatcher::class);

        $guard = new PasswordPolicyChangeGuard(
            $this->fromContainer(
                PasswordChangeConstraintChain::class,
                [ClockInterface::class => $this->clock],
                $options,
            ),
            $this->fromContainer(
                PasswordChangeRecorder::class,
                [ClockInterface::class => $this->clock],
                $options,
            ),
            new PasswordPolicyResolver(
                $this->backend,
                new DefaultPolicySource(
                    $this->backend,
                    $policy,
                ),
            ),
            $this->context,
            new EventLogger(null, EventLogPolicy::all()),
            $container->get(PasswordStorageService::class),
            $container->forConnection(
                $this->createMock(Socket::class),
                new ConnectionContext(),
            )->get(PasswordPolicyBindGuard::class),
        );

        return new PasswordPolicyWriteHandler(
            $this->backend,
            $writes,
            $guard,
            $container->get(PasswordStorageService::class),
        );
    }

    private function lockoutPolicy(): PasswordPolicy
    {
        return new PasswordPolicy(lockout: new PasswordLockoutRules(
            enabled: true,
            maxFailure: 3,
        ));
    }

    private function modify(Change ...$changes): UpdateCommand
    {
        return new UpdateCommand(
            new Dn(self::USER_DN),
            $changes,
        );
    }

    private function passwordDelete(string $value): UpdateCommand
    {
        return $this->modify(Change::delete(
            'userPassword',
            $value,
        ));
    }

    private function assertNoSuchAttribute(
        PasswordPolicyWriteHandler $handler,
        UpdateCommand $command,
        ?BindToken $token = null,
    ): void {
        try {
            $handler->handle(
                $command,
                $this->writeContext($token),
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::NO_SUCH_ATTRIBUTE,
                $e->getCode(),
            );
        }
    }

    /**
     * @return list<string>
     */
    private function failureTimes(): array
    {
        return array_values($this->backend->get(new Dn(self::USER_DN))
            ?->get(PasswordPolicyOid::NAME_PWD_FAILURE_TIME)
            ?->getValues() ?? []);
    }

    /**
     * @return list<string>
     */
    private function historyData(): array
    {
        return array_map(
            static fn(string $value): string => HistoryEntry::decode($value)->data,
            array_values($this->backend->get(new Dn(self::USER_DN))
                ?->get(PasswordPolicyOid::NAME_PWD_HISTORY)
                ?->getValues() ?? []),
        );
    }

    private function writeContext(?BindToken $token = null): WriteContext
    {
        return new WriteContext(
            $token ?? BindToken::fromDn(self::USER_DN),
            new ControlBag(),
        );
    }

    private function tokenBoundAs(string $name): BindToken
    {
        return new BindToken(
            AuthzId::fromDn(new Dn(self::USER_DN)),
            $name,
        );
    }

    private function historyValue(string $plaintext): string
    {
        return HistoryEntry::forStoredPassword(
            $this->clock->now(),
            '{BCRYPT}' . password_hash($plaintext, PASSWORD_BCRYPT, ['cost' => 4]),
        )->encode();
    }
}
