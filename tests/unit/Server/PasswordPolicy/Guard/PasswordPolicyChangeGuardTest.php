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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy\Guard;

use DateInterval;
use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\DefaultPolicySource;
use FreeDSx\Ldap\Server\Config\PasswordStorage;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountState;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordModifyAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindFailureRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindSuccessRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeConstraintChain;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindOutcomeReporter;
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
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\TestCase;
use FreeDSx\Ldap\ServerOptions;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Server\Backend\Auth\CountingPasswordStorageService;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Server\PasswordPolicy\RecordingBindStrategy;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;

final class PasswordPolicyChangeGuardTest extends TestCase
{
    use ServerContainerTrait;

    private const NOW = '2026-05-20T12:00:00Z';

    private const DN = 'cn=user,dc=foo,dc=bar';

    private const UNREADABLE_HISTORY = [
        'not-a-history-value',
        '20240101000000.919Z#1.3.6.1.4.1.1466.115.121.1.40#{SSHA}three-fields',
    ];

    private const UUID = '11111111-1111-4111-8111-111111111111';

    private const CURRENT_PASSWORD = 'current-password';

    private FrozenClock $clock;

    private PasswordPolicyContext $context;

    private RecordingLogger $logger;

    private RecordingBindStrategy $strategy;

    protected function setUp(): void
    {
        $this->clock = FrozenClock::fromString(self::NOW);
        $this->context = new PasswordPolicyContext();
        $this->logger = new RecordingLogger();
        $this->strategy = new RecordingBindStrategy($this->fromContainer(
            AccountStateEvaluator::class,
            [ClockInterface::class => $this->clock],
        ));
    }

    public function test_no_governing_policy_yields_no_changes(): void
    {
        $changes = $this->guard(null)->enforce(
            $this->attempt($this->entry(), 'whatever'),
        )->changes;

        self::assertTrue($changes->isEmpty());
        self::assertNull($this->context->getOutcome());
    }

    public function test_too_short_password_is_rejected(): void
    {
        $this->assertRejectedWith(
            PwdPolicyError::PASSWORD_TOO_SHORT,
            ResultCode::CONSTRAINT_VIOLATION,
            fn(): mixed => $this->guard(new PasswordPolicy(
                quality: new PasswordQualityRules(minLength: 8),
            ))->enforce($this->attempt($this->entry(), 'short')),
        );
    }

    public function test_change_within_min_age_is_rejected(): void
    {
        $this->assertRejectedWith(
            PwdPolicyError::PASSWORD_TOO_YOUNG,
            ResultCode::CONSTRAINT_VIOLATION,
            fn(): mixed => $this->guard(new PasswordPolicy(
                change: new PasswordChangeRules(minAge: 3600),
            ))->enforce($this->attempt(
                $this->entry([
                    PasswordPolicyOid::NAME_PWD_CHANGED_TIME => $this->minutesAgo(30),
                ]),
                'a-fresh-password',
            )),
        );
    }

    public function test_reused_password_is_rejected(): void
    {
        $this->assertRejectedWith(
            PwdPolicyError::PASSWORD_IN_HISTORY,
            ResultCode::CONSTRAINT_VIOLATION,
            fn(): mixed => $this->guard(new PasswordPolicy(
                quality: new PasswordQualityRules(inHistory: 5),
            ))->enforce($this->attempt(
                $this->entry([
                    PasswordPolicyOid::NAME_PWD_HISTORY => $this->historyValue('reused-password'),
                ]),
                'reused-password',
            )),
        );
    }

    public function test_safe_modify_requires_the_old_password(): void
    {
        $this->assertRejectedWith(
            PwdPolicyError::MUST_SUPPLY_OLD_PASSWORD,
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            fn(): mixed => $this->guard(new PasswordPolicy(
                change: new PasswordChangeRules(safeModify: true),
            ))->enforce($this->attempt($this->entry(), 'a-fresh-password')),
        );
    }

    public function test_self_change_blocked_when_not_allowed(): void
    {
        $this->assertRejectedWith(
            PwdPolicyError::PASSWORD_MOD_NOT_ALLOWED,
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            fn(): mixed => $this->guard(new PasswordPolicy(
                change: new PasswordChangeRules(allowUserChange: false),
            ))->enforce($this->attempt($this->entry(), 'a-fresh-password')),
        );
    }

    public function test_allowed_change_returns_bookkeeping_deltas(): void
    {
        $changes = $this->guard(new PasswordPolicy(
            quality: new PasswordQualityRules(inHistory: 3),
        ))->enforce($this->attempt(
            $this->entry([PasswordPolicyOid::NAME_PWD_RESET => 'TRUE']),
            'a-fresh-password',
            '{BCRYPT}' . password_hash('a-fresh-password', PASSWORD_BCRYPT, ['cost' => 4]),
        ))->changes;

        self::assertNull($this->context->getOutcome());
        $names = $this->changedAttributes($changes->changes);
        self::assertContains(
            PasswordPolicyOid::NAME_PWD_CHANGED_TIME,
            $names,
        );
        self::assertContains(
            PasswordPolicyOid::NAME_PWD_HISTORY,
            $names,
        );
        self::assertContains(
            PasswordPolicyOid::NAME_PWD_RESET,
            $names,
        );
    }

    public function test_admin_reset_is_exempt_from_safe_modify_and_min_age(): void
    {
        $changes = $this->guard(new PasswordPolicy(
            change: new PasswordChangeRules(
                minAge: 3600,
                safeModify: true,
            ),
        ))->enforce($this->attempt(
            $this->entry([
                PasswordPolicyOid::NAME_PWD_CHANGED_TIME => $this->minutesAgo(30),
            ]),
            'admin-set-password',
            isSelf: false,
        ))->changes;

        self::assertNull($this->context->getOutcome());
        self::assertContains(
            PasswordPolicyOid::NAME_PWD_CHANGED_TIME,
            $this->changedAttributes($changes->changes),
        );
    }

    public function test_a_stored_change_warns_of_history_values_it_cannot_read_naming_only_the_entry_and_attribute(): void
    {
        $guard = $this->guard(new PasswordPolicy(
            quality: new PasswordQualityRules(inHistory: 3),
        ));
        $decision = $guard->enforce($this->attempt(
            $this->entry([PasswordPolicyOid::NAME_PWD_HISTORY => self::UNREADABLE_HISTORY]),
            'a-fresh-password',
        ));

        $guard->reportStored(
            $decision,
            new Dn(self::DN),
        );

        $context = $this->contextOf(ServerEvent::PasswordPolicyHistoryUnreadable);
        self::assertSame(
            [EventContext::DN => self::DN],
            $context[EventContext::TARGET] ?? null,
        );
        self::assertSame(
            PasswordPolicyOid::NAME_PWD_HISTORY,
            $context[EventContext::ATTRIBUTE] ?? null,
        );
        self::assertStringNotContainsString(
            'not-a-history-value',
            json_encode(
                $this->logger->records,
                JSON_THROW_ON_ERROR,
            ),
        );
    }

    public function test_a_change_drops_the_history_values_it_cannot_read(): void
    {
        $readable = $this->historyValue('an-old-password');

        $changes = $this->guard(new PasswordPolicy(
            quality: new PasswordQualityRules(inHistory: 3),
        ))->enforce($this->attempt(
            $this->entry([PasswordPolicyOid::NAME_PWD_HISTORY => [$readable, ...self::UNREADABLE_HISTORY]]),
            'a-fresh-password',
        ))->changes;

        self::assertSame(
            [$readable],
            $this->historyWrittenBy($changes->changes),
        );
    }

    public function test_a_change_under_a_policy_keeping_no_history_does_not_warn_of_its_values(): void
    {
        $guard = $this->guard(new PasswordPolicy());
        $decision = $guard->enforce($this->attempt(
            $this->entry([PasswordPolicyOid::NAME_PWD_HISTORY => self::UNREADABLE_HISTORY]),
            'a-fresh-password',
        ));

        $guard->reportStored(
            $decision,
            new Dn(self::DN),
        );

        self::assertNotContains(
            ServerEvent::PasswordPolicyHistoryUnreadable->value,
            $this->recordedEvents(),
        );
    }

    public function test_a_removal_under_no_policy_records_nothing(): void
    {
        $decision = $this->guard(null)->recordRemoval($this->entry([
            'userPassword' => '{SSHA}removed',
        ]));

        self::assertTrue($decision->changes->isEmpty());
    }

    public function test_a_removal_records_the_untagged_values_the_entry_held_in_history(): void
    {
        $decision = $this->guard(new PasswordPolicy(
            quality: new PasswordQualityRules(inHistory: 3),
        ))->recordRemoval($this->entry([
            'userPassword' => '{SSHA}removed',
            'userPassword;x-tagged' => '{SSHA}tagged',
        ]));

        self::assertSame(
            ['{SSHA}removed'],
            array_map(
                static fn(string $value): string => HistoryEntry::decode($value)->data,
                $this->historyWrittenBy($decision->changes->changes),
            ),
        );
    }

    public function test_a_removal_warns_of_history_values_it_cannot_read(): void
    {
        $guard = $this->guard(new PasswordPolicy(
            quality: new PasswordQualityRules(inHistory: 3),
        ));
        $decision = $guard->recordRemoval($this->entry([
            'userPassword' => '{SSHA}removed',
            PasswordPolicyOid::NAME_PWD_HISTORY => self::UNREADABLE_HISTORY,
        ]));

        $guard->reportStored(
            $decision,
            new Dn(self::DN),
        );

        self::assertContains(
            ServerEvent::PasswordPolicyHistoryUnreadable->value,
            $this->recordedEvents(),
        );
    }

    public function test_a_removal_from_an_entry_holding_no_password_does_not_warn_of_its_history(): void
    {
        $guard = $this->guard(new PasswordPolicy(
            quality: new PasswordQualityRules(inHistory: 3),
        ));
        $decision = $guard->recordRemoval($this->entry([
            PasswordPolicyOid::NAME_PWD_HISTORY => self::UNREADABLE_HISTORY,
        ]));

        $guard->reportStored(
            $decision,
            new Dn(self::DN),
        );

        self::assertTrue($decision->changes->isEmpty());
        self::assertNotContains(
            ServerEvent::PasswordPolicyHistoryUnreadable->value,
            $this->recordedEvents(),
        );
    }

    public function test_a_wrong_safe_modify_password_is_counted_and_answered_before_a_history_violation(): void
    {
        $this->assertWrongPassword(fn(): mixed => $this->guard(new PasswordPolicy(
            change: new PasswordChangeRules(safeModify: true),
            quality: new PasswordQualityRules(inHistory: 3),
            lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 3,
            ),
        ))->enforce($this->attempt(
            $this->entryWithPassword([
                PasswordPolicyOid::NAME_PWD_HISTORY => $this->historyValue('reused-password'),
            ]),
            'reused-password',
            'wrong-password',
        )));

        self::assertSame(
            [PasswordPolicyOid::NAME_PWD_FAILURE_TIME],
            $this->changedAttributes($this->strategy->recordedChanges->changes),
        );
    }

    public function test_the_lockout_a_wrong_safe_modify_password_trips_is_what_the_response_control_reports(): void
    {
        $guard = $this->guard(
            new PasswordPolicy(
                change: new PasswordChangeRules(safeModify: true),
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 1,
                ),
            ),
            reportAccountLock: true,
        );

        $this->assertWrongPassword(fn(): mixed => $guard->enforce($this->attempt(
            $this->entryWithPassword(),
            'a-fresh-password',
            'wrong-password',
        )));

        self::assertSame(
            PwdPolicyError::ACCOUNT_LOCKED,
            $this->context->getOutcome()?->errorCode,
        );
    }

    public function test_a_wrong_safe_modify_password_records_nothing_under_a_policy_that_neither_locks_nor_delays(): void
    {
        $this->assertWrongPassword(fn(): mixed => $this->guard(new PasswordPolicy(
            change: new PasswordChangeRules(safeModify: true),
        ))->enforce($this->attempt(
            $this->entryWithPassword(),
            'a-fresh-password',
            'wrong-password',
        )));

        self::assertTrue($this->strategy->recordedChanges->isEmpty());
        self::assertContains(
            ServerEvent::PasswordPolicyChangeRejected->value,
            $this->recordedEvents(),
        );
    }

    public function test_a_disallowed_self_change_is_refused_before_its_old_password_is_checked(): void
    {
        $this->assertRejectedWith(
            PwdPolicyError::PASSWORD_MOD_NOT_ALLOWED,
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            fn(): mixed => $this->guard(new PasswordPolicy(
                change: new PasswordChangeRules(
                    allowUserChange: false,
                    safeModify: true,
                ),
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 3,
                ),
            ))->enforce($this->attempt(
                $this->entryWithPassword(),
                'a-fresh-password',
                'wrong-password',
            )),
        );
        self::assertTrue($this->strategy->recordedChanges->isEmpty());
    }

    public function test_a_locked_account_is_refused_before_its_old_password_is_checked(): void
    {
        $passwordStorage = new CountingPasswordStorageService(PasswordStorage::ssha());

        $this->assertWrongPassword(fn(): mixed => $this->guard(
            new PasswordPolicy(change: new PasswordChangeRules(safeModify: true)),
            passwordStorage: $passwordStorage,
        )->enforce($this->attempt(
            $this->entryWithPassword([
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
            ]),
            'a-fresh-password',
            self::CURRENT_PASSWORD,
        )));

        self::assertSame(
            [AccountState::Disabled->value],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyChangeRejected,
                EventContext::REASON,
            ),
        );
        self::assertSame(
            0,
            $passwordStorage->verifications(),
        );
    }

    public function test_a_safe_modify_password_held_only_under_an_option_does_not_verify(): void
    {
        $this->assertWrongPassword(fn(): mixed => $this->guard(new PasswordPolicy(
            change: new PasswordChangeRules(safeModify: true),
        ))->enforce($this->attempt(
            $this->entry([
                'entryUUID' => self::UUID,
                'userPassword;x-tag' => $this->fromContainer(PasswordStorageService::class)->encode(
                    self::CURRENT_PASSWORD,
                ),
            ]),
            'a-fresh-password',
            self::CURRENT_PASSWORD,
        )));
    }

    public function test_a_wrong_old_password_recorded_for_an_account_is_counted_as_a_failed_authentication(): void
    {
        $this->guard(new PasswordPolicy(
            lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 3,
            ),
        ))->recordWrongOldPassword(
            $this->entryWithPassword(),
            BindToken::fromDn(self::DN),
        );

        self::assertSame(
            [PasswordPolicyOid::NAME_PWD_FAILURE_TIME],
            $this->changedAttributes($this->strategy->recordedChanges->changes),
        );
        self::assertContains(
            ServerEvent::PasswordPolicyChangeRejected->value,
            $this->recordedEvents(),
        );
    }

    public function test_a_wrong_old_password_recorded_for_an_account_without_a_policy_changes_nothing(): void
    {
        $this->guard(null)->recordWrongOldPassword(
            $this->entryWithPassword(),
            BindToken::fromDn(self::DN),
        );

        self::assertTrue($this->strategy->recordedChanges->isEmpty());
        self::assertSame(
            [],
            $this->recordedEvents(),
        );
    }

    public function test_a_locked_account_may_not_have_an_old_password_checked(): void
    {
        $this->assertWrongPassword(function (): void {
            $this->guard(new PasswordPolicy())->assertOldPasswordCheckable(
                $this->entryWithPassword([
                    PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
                ]),
                BindToken::fromDn(self::DN),
            );
        });
    }

    public function test_a_disabled_account_no_policy_governs_may_not_have_an_old_password_checked(): void
    {
        $this->assertWrongPassword(function (): void {
            $this->guard(null)->assertOldPasswordCheckable(
                $this->entryWithPassword([
                    PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
                ]),
                BindToken::fromDn(self::DN),
            );
        });
    }

    public function test_an_account_no_policy_governs_may_have_an_old_password_checked(): void
    {
        $this->expectNotToPerformAssertions();

        $this->guard(null)->assertOldPasswordCheckable(
            $this->entryWithPassword(),
            BindToken::fromDn(self::DN),
        );
    }

    public function test_an_account_that_may_bind_may_have_an_old_password_checked(): void
    {
        $this->expectNotToPerformAssertions();

        $this->guard(new PasswordPolicy())->assertOldPasswordCheckable(
            $this->entryWithPassword(),
            BindToken::fromDn(self::DN),
        );
    }

    public function test_a_session_that_must_change_its_password_may_target_its_own_entry(): void
    {
        $token = BindToken::fromDn('cn=user,dc=foo,dc=bar');
        $token->markMustChangePassword();

        $this->guard(null)->assertMayTarget(
            $token,
            true,
        );

        self::assertNull($this->context->getOutcome());
    }

    public function test_a_session_free_of_a_forced_change_may_target_another_entry(): void
    {
        $this->guard(null)->assertMayTarget(
            BindToken::fromDn('cn=admin,dc=foo,dc=bar'),
            false,
        );

        self::assertNull($this->context->getOutcome());
    }

    public function test_a_session_that_must_change_its_password_is_refused_another_entry_with_the_reset_error(): void
    {
        $token = BindToken::fromDn('cn=user,dc=foo,dc=bar');
        $token->markMustChangePassword();

        try {
            $this->guard(null)->assertMayTarget(
                $token,
                false,
            );
            self::fail('The session was not refused.');
        } catch (OperationException $e) {
            self::assertSame(
                [
                    ResultCode::UNWILLING_TO_PERFORM,
                    PwdPolicyError::CHANGE_AFTER_RESET,
                ],
                [
                    $e->getCode(),
                    $this->context->getOutcome()?->errorCode,
                ],
            );
        }
    }

    protected function makeServerOptions(): ServerOptions
    {
        return TestServerOptions::cheaplyHashed();
    }

    private function assertRejectedWith(
        int $expectedError,
        int $expectedResultCode,
        callable $act,
    ): void {
        try {
            $act();
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                $expectedResultCode,
                $e->getCode(),
            );
        }

        self::assertSame(
            $expectedError,
            $this->context->getOutcome()?->errorCode,
        );
        self::assertContains(
            ServerEvent::PasswordPolicyChangeRejected->value,
            $this->recordedEvents(),
        );
    }

    private function attempt(
        Entry $target,
        string $newPassword,
        ?string $oldPassword = null,
        bool $isSelf = true,
    ): PasswordModifyAttempt {
        return new PasswordModifyAttempt(
            target: $target,
            newPassword: $newPassword,
            oldPassword: $oldPassword,
            isSelf: $isSelf,
        );
    }

    private function assertWrongPassword(callable $act): void
    {
        try {
            $act();
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        }
    }

    private function guard(
        ?PasswordPolicy $policy,
        bool $reportAccountLock = false,
        ?PasswordStorageService $passwordStorage = null,
    ): PasswordPolicyChangeGuard {
        $eventLogger = new EventLogger(
            $this->logger,
            EventLogPolicy::all(),
        );

        return new PasswordPolicyChangeGuard(
            $this->fromContainer(
                PasswordChangeConstraintChain::class,
                [ClockInterface::class => $this->clock],
            ),
            $this->fromContainer(
                PasswordChangeRecorder::class,
                [ClockInterface::class => $this->clock],
            ),
            new PasswordPolicyResolver(
                $this->createStub(ReadBackendInterface::class),
                new DefaultPolicySource(
                    $this->createStub(ReadBackendInterface::class),
                    $policy,
                ),
            ),
            $this->context,
            $eventLogger,
            $passwordStorage ?? $this->fromContainer(PasswordStorageService::class),
            new PasswordPolicyBindGuard(
                $this->fromContainer(
                    BindFailureRecorder::class,
                    [ClockInterface::class => $this->clock],
                ),
                $this->fromContainer(
                    BindSuccessRecorder::class,
                    [ClockInterface::class => $this->clock],
                ),
                $this->strategy,
                new BindOutcomeReporter(
                    $this->context,
                    $eventLogger,
                    new AccountChangeReporter($eventLogger),
                    $reportAccountLock,
                ),
                new RecordingSleeper(),
                $this->fromContainer(
                    AccountStateEvaluator::class,
                    [ClockInterface::class => $this->clock],
                ),
            ),
        );
    }

    /**
     * @param array<string, string|list<string>> $extra
     */
    private function entryWithPassword(array $extra = []): Entry
    {
        return $this->entry([
            'entryUUID' => self::UUID,
            'userPassword' => $this->fromContainer(PasswordStorageService::class)->encode(self::CURRENT_PASSWORD),
        ] + $extra);
    }

    /**
     * @param array<string, string|list<string>> $extra
     */
    private function entry(array $extra = []): Entry
    {
        return Entry::fromArray(
            self::DN,
            [
                'objectClass' => ['inetOrgPerson'],
                'cn' => ['user'],
            ] + $extra,
        );
    }

    private function minutesAgo(int $minutes): string
    {
        return GeneralizedTime::format(
            $this->clock
                ->now()
                ->sub(new DateInterval(sprintf('PT%dM', $minutes))),
        );
    }

    private function historyValue(string $plaintext): string
    {
        return HistoryEntry::forStoredPassword(
            $this->clock->now(),
            '{BCRYPT}' . password_hash($plaintext, PASSWORD_BCRYPT, ['cost' => 4]),
        )->encode();
    }

    /**
     * @param list<Change> $changes
     * @return list<string>
     */
    private function changedAttributes(array $changes): array
    {
        return array_map(
            static fn(Change $change): string => $change->getAttribute()->getName(),
            $changes,
        );
    }

    /**
     * @param list<Change> $changes
     * @return list<string>
     */
    private function historyWrittenBy(array $changes): array
    {
        foreach ($changes as $change) {
            if ($change->getAttribute()->getName() === PasswordPolicyOid::NAME_PWD_HISTORY) {
                return array_values($change->getAttribute()->getValues());
            }
        }

        self::fail('The change wrote no history.');
    }

    /**
     * @return array<string, mixed>
     */
    private function contextOf(ServerEvent $event): array
    {
        foreach ($this->logger->records as $record) {
            if (($record['context'][EventContext::EVENT] ?? null) === $event->value) {
                return $record['context'];
            }
        }

        self::fail(sprintf(
            'The %s event was not recorded.',
            $event->value,
        ));
    }

    /**
     * @return list<string>
     */
    private function recordedEvents(): array
    {
        $events = [];
        foreach ($this->logger->records as $record) {
            $event = $record['context']['event'] ?? null;
            if (is_string($event)) {
                $events[] = $event;
            }
        }

        return $events;
    }
}
