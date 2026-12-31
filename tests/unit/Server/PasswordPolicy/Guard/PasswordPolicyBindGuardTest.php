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
use DateTimeImmutable;
use LogicException;
use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AnswerableExceptionInterface;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\UnreadablePasswordPolicyException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OutdatedSchemaException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageBusyException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageResourceExhaustedException;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\Logging\BindRefusedReason;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindFailureRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindSuccessRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReason;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountState;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateChange;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\RecordedOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindOutcomeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindStrategy\PasswordPolicyBindStrategyInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyBindGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordBindAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyContext;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordChangeRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordExpirationRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ChangeState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ExpirationState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\LockoutState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ValidityWindow;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\PasswordPolicy\RecordingBindStrategy;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class PasswordPolicyBindGuardTest extends TestCase
{
    use ServerContainerTrait;

    private const NOW = '2026-05-20T12:00:00Z';

    private const DN = 'cn=foo,dc=example,dc=com';

    private FrozenClock $clock;

    private RecordingLogger $logger;

    private PasswordPolicyContext $context;

    private RecordingSleeper $sleeper;

    private BindFailureRecorder $failureRecorder;

    private BindSuccessRecorder $successRecorder;

    private RecordingBindStrategy $strategy;

    private PasswordPolicyBindGuard $subject;

    protected function setUp(): void
    {
        $this->clock = FrozenClock::fromString(self::NOW);
        $this->logger = new RecordingLogger();
        $this->context = new PasswordPolicyContext();
        $this->sleeper = new RecordingSleeper();
        $this->failureRecorder = $this->fromContainer(
            BindFailureRecorder::class,
            [ClockInterface::class => $this->clock],
        );
        $this->successRecorder = $this->fromContainer(
            BindSuccessRecorder::class,
            [ClockInterface::class => $this->clock],
        );
        $this->strategy = new RecordingBindStrategy($this->fromContainer(
            AccountStateEvaluator::class,
            [ClockInterface::class => $this->clock],
        ));

        $this->subject = $this->guardOver($this->strategy);
    }

    public function test_preBind_allows_an_unlocked_account(): void
    {
        $this->subject->preBind($this->attempt(new UserPasswordState()));

        self::assertNull($this->context->getOutcome());
        self::assertTrue($this->strategy->recordedChanges->isEmpty());
        self::assertSame(
            [],
            $this->sleeper->durations,
        );
    }

    public function test_preBind_denies_a_locked_account_as_a_wrong_password(): void
    {
        try {
            $this->subject->preBind($this->attempt(
                new UserPasswordState(lockout: new LockoutState(permanentlyLocked: true)),
            ));
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.'],
                [$e->getCode(), $e->getMessage()],
            );
        }

        self::assertTrue($this->context->getOutcome()?->denied);
        self::assertNull($this->context->getOutcome()->errorCode);
        $this->assertEventRecorded(ServerEvent::PasswordPolicyBindRefused);
        $this->assertNoEventRecorded(ServerEvent::PasswordPolicyAccountLocked);
    }

    /**
     * @return array<string, array{UserPasswordState, PasswordPolicy, AccountState}>
     */
    public static function refusingStateProvider(): array
    {
        $now = new DateTimeImmutable(self::NOW);

        return [
            'disabled' => [
                new UserPasswordState(lockout: new LockoutState(permanentlyLocked: true)),
                new PasswordPolicy(),
                AccountState::Disabled,
            ],
            'locked out' => [
                new UserPasswordState(lockout: new LockoutState(lockedAt: $now->modify('-5 minutes'))),
                new PasswordPolicy(lockout: new PasswordLockoutRules(enabled: true)),
                AccountState::LockedOut,
            ],
            'not yet valid' => [
                new UserPasswordState(validity: new ValidityWindow(startTime: $now->modify('+1 hour'))),
                new PasswordPolicy(),
                AccountState::NotYetValid,
            ],
            'no longer valid' => [
                new UserPasswordState(validity: new ValidityWindow(endTime: $now)),
                new PasswordPolicy(),
                AccountState::NoLongerValid,
            ],
            'idle' => [
                new UserPasswordState(expiration: new ExpirationState(lastSuccess: $now->modify('-120 minutes'))),
                new PasswordPolicy(expiration: new PasswordExpirationRules(maxIdle: 3600)),
                AccountState::Idle,
            ],
        ];
    }

    #[DataProvider('refusingStateProvider')]
    public function test_preBind_refuses_every_state_that_bars_a_bind_as_a_wrong_password_and_logs_the_state(
        UserPasswordState $state,
        PasswordPolicy $policy,
        AccountState $expected,
    ): void {
        try {
            $this->subject->preBind($this->attempt(
                $state,
                $policy,
            ));
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.'],
                [$e->getCode(), $e->getMessage()],
            );
        }

        self::assertSame(
            [$expected->value],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyBindRefused,
                EventContext::REASON,
            ),
        );
    }

    public function test_preVerify_refuses_a_locked_account_after_the_delay_as_a_rejected_change(): void
    {
        $policy = new PasswordPolicy(lockout: new PasswordLockoutRules(
            minDelay: 2,
            maxDelay: 8,
        ));

        try {
            $this->subject->preVerify($this->attempt(
                new UserPasswordState(lockout: new LockoutState(permanentlyLocked: true)),
                $policy,
            ));
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.'],
                [$e->getCode(), $e->getMessage()],
            );
        }

        self::assertSame(
            [AccountState::Disabled->value],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyChangeRejected,
                EventContext::REASON,
            ),
        );
        self::assertSame(
            [$this->failureRecorder->initialDelay($policy)],
            $this->sleeper->durations,
        );
        $this->assertNoEventRecorded(ServerEvent::PasswordPolicyBindRefused);
    }

    public function test_an_old_password_failure_names_its_actor_and_any_proxying_identity(): void
    {
        $this->strategy->storedChange = $this->lockoutBegun();

        $this->subject->recordFailure($this->attemptAtThreshold(BindToken::fromDn(
            self::DN,
            3,
            new Dn('cn=admin,dc=example,dc=com'),
        )));

        self::assertSame(
            [[EventContext::DN => 'cn=admin,dc=example,dc=com']],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyAccountLocked,
                EventContext::AUTHORIZED_BY,
            ),
        );
    }

    public function test_refuseUnreadablePolicy_answers_as_a_wrong_password_and_reports_it(): void
    {
        try {
            $this->subject->refuseUnreadablePolicy(
                'foo',
                new Dn(self::DN),
                new UnreadablePasswordPolicyException(new Dn('dc=example,dc=com')),
                new PasswordPolicy(),
            );
        } catch (OperationException $e) {
            self::assertSame(
                [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.'],
                [$e->getCode(), $e->getMessage()],
            );
        }

        $this->assertEventRecorded(ServerEvent::PasswordPolicyUnreadable);
    }

    public function test_refuseUnreadablePolicy_waits_the_delay_an_unknown_name_waits(): void
    {
        try {
            $this->subject->refuseUnreadablePolicy(
                'foo',
                new Dn(self::DN),
                new UnreadablePasswordPolicyException(new Dn('dc=example,dc=com')),
                new PasswordPolicy(
                    lockout: new PasswordLockoutRules(
                        minDelay: 2,
                        maxDelay: 4,
                    ),
                ),
            );
        } catch (OperationException) {
        }

        self::assertSame(
            [2.0],
            $this->sleeper->durations,
        );
    }

    public function test_refuseUnreadablePolicy_waits_nothing_when_the_default_policy_cannot_be_read(): void
    {
        try {
            $this->subject->refuseUnreadablePolicy(
                'foo',
                new Dn(self::DN),
                new UnreadablePasswordPolicyException(new Dn('dc=example,dc=com')),
                null,
            );
        } catch (OperationException) {
        }

        self::assertSame(
            [],
            $this->sleeper->durations,
        );
    }

    public function test_preBind_waits_the_first_failure_delay_before_refusing(): void
    {
        try {
            $this->subject->preBind($this->attempt(
                new UserPasswordState(lockout: new LockoutState(permanentlyLocked: true)),
                new PasswordPolicy(
                    lockout: new PasswordLockoutRules(
                        enabled: true,
                        minDelay: 2,
                        maxDelay: 4,
                    ),
                ),
            ));
            self::fail('Expected an OperationException.');
        } catch (OperationException) {
        }

        self::assertSame(
            [2.0],
            $this->sleeper->durations,
        );
    }

    public function test_preBind_reports_a_locked_account_when_configured(): void
    {
        try {
            $this->reportingGuard()->preBind($this->attempt(
                new UserPasswordState(lockout: new LockoutState(permanentlyLocked: true)),
            ));
            self::fail('Expected an OperationException.');
        } catch (OperationException) {
        }

        self::assertSame(
            PwdPolicyError::ACCOUNT_LOCKED,
            $this->context->getOutcome()?->errorCode,
        );
    }

    public function test_preBindUngoverned_allows_an_account_its_entry_does_not_disable(): void
    {
        $this->subject->preBindUngoverned(
            'foo',
            Entry::fromArray(self::DN),
        );

        self::assertNull($this->context->getOutcome());
        $this->assertNoEventRecorded(ServerEvent::PasswordPolicyBindRefused);
    }

    public function test_preBindUngoverned_refuses_a_disabled_account_as_a_wrong_password_without_a_delay(): void
    {
        try {
            $this->subject->preBindUngoverned(
                'foo',
                $this->disabledEntry(),
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.'],
                [$e->getCode(), $e->getMessage()],
            );
        }

        self::assertSame(
            [AccountState::Disabled->value],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyBindRefused,
                EventContext::REASON,
            ),
        );
        self::assertSame(
            [],
            $this->sleeper->durations,
        );
        self::assertTrue($this->strategy->recordedChanges->isEmpty());
    }

    public function test_preBindUngoverned_refuses_an_account_past_its_end_time(): void
    {
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject->preBindUngoverned(
            'foo',
            Entry::fromArray(
                self::DN,
                [PasswordPolicyOid::NAME_PWD_END_TIME => '20260520115959Z'],
            ),
        );
    }

    public function test_preBindUngoverned_reports_a_locked_account_when_configured(): void
    {
        try {
            $this->reportingGuard()->preBindUngoverned(
                'foo',
                $this->disabledEntry(),
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException) {
        }

        self::assertSame(
            PwdPolicyError::ACCOUNT_LOCKED,
            $this->context->getOutcome()?->errorCode,
        );
    }

    public function test_preVerifyUngoverned_refuses_a_disabled_account_as_a_rejected_change(): void
    {
        try {
            $this->subject->preVerifyUngoverned(
                $this->disabledEntry(),
                BindToken::fromDn(self::DN),
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        }

        self::assertSame(
            [AccountState::Disabled->value],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyChangeRejected,
                EventContext::REASON,
            ),
        );
        $this->assertNoEventRecorded(ServerEvent::PasswordPolicyBindRefused);
    }

    public function test_preVerifyUngoverned_allows_an_account_its_entry_does_not_disable(): void
    {
        $this->subject->preVerifyUngoverned(
            Entry::fromArray(self::DN),
            BindToken::fromDn(self::DN),
        );

        $this->assertNoEventRecorded(ServerEvent::PasswordPolicyChangeRejected);
    }

    public function test_recordFailure_below_threshold_writes_without_locking(): void
    {
        $this->subject->recordFailure($this->attempt(
            new UserPasswordState(),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 3,
                ),
            ),
        ));

        self::assertNull($this->context->getOutcome());
        $this->assertWroteAttribute(PasswordPolicyOid::NAME_PWD_FAILURE_TIME);
        $this->assertNoEventRecorded(ServerEvent::PasswordPolicyAccountLocked);
    }

    public function test_recordFailure_trips_lockout_at_threshold(): void
    {
        $this->subject->recordFailure($this->attemptAtThreshold());

        self::assertTrue($this->context->getOutcome()?->denied);
        self::assertNull($this->context->getOutcome()->errorCode);
        $this->assertWroteAttribute(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME);
    }

    public function test_recordFailure_logs_the_lockout_its_write_stored(): void
    {
        $this->strategy->storedChange = $this->lockoutBegun();

        $this->subject->recordFailure($this->attemptAtThreshold());

        $this->assertEventRecorded(ServerEvent::PasswordPolicyAccountLocked);
    }

    public function test_recordFailure_reports_the_lock_it_trips_when_configured(): void
    {
        $this->reportingGuard()->recordFailure($this->attemptAtThreshold());

        self::assertSame(
            PwdPolicyError::ACCOUNT_LOCKED,
            $this->context->getOutcome()?->errorCode,
        );
    }

    public function test_recordFailure_delays_the_response_by_the_configured_delay(): void
    {
        $this->subject->recordFailure($this->attempt(
            new UserPasswordState(),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    minDelay: 3,
                    maxDelay: 60,
                ),
            ),
        ));

        self::assertSame(
            [3.0],
            $this->sleeper->durations,
        );
    }

    public function test_recordFailure_requests_no_delay_when_unconfigured(): void
    {
        $this->subject->recordFailure($this->attempt(
            new UserPasswordState(),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 3,
                ),
            ),
        ));

        self::assertSame(
            [0.0],
            $this->sleeper->durations,
        );
    }

    public function test_recordSuccess_clean_state_stamps_last_success(): void
    {
        $this->subject->recordSuccess($this->attempt(new UserPasswordState()));

        self::assertFalse($this->context->getOutcome()?->denied);
        $this->assertWroteAttribute(PasswordPolicyOid::NAME_PWD_LAST_SUCCESS);
    }

    public function test_recordSuccess_expired_without_grace_denies(): void
    {
        try {
            $this->subject->recordSuccess($this->attempt(
                new UserPasswordState(expiration: new ExpirationState(changedAt: $this->minutesAgo(120))),
                new PasswordPolicy(
                    expiration: new PasswordExpirationRules(maxAge: 3600),
                ),
            ));
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        }

        self::assertSame(
            PwdPolicyError::PASSWORD_EXPIRED,
            $this->context->getOutcome()?->errorCode,
        );
        self::assertTrue($this->strategy->recordedChanges->isEmpty());
        self::assertSame(
            [BindRefusedReason::Expired->value],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyBindRefused,
                EventContext::REASON,
            ),
        );
    }

    public function test_recordSuccess_expired_within_grace_warns_and_records(): void
    {
        $this->subject->recordSuccess($this->attempt(
            new UserPasswordState(expiration: new ExpirationState(changedAt: $this->minutesAgo(120))),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(
                    maxAge: 3600,
                    graceAuthnLimit: 3,
                ),
            ),
        ));

        self::assertSame(
            2,
            $this->context->getOutcome()?->graceRemaining,
        );
        $this->assertWroteAttribute(PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME);
        $this->assertEventRecorded(ServerEvent::PasswordPolicyGraceLogin);
    }

    public function test_recordSuccess_unlocks_a_previously_locked_account(): void
    {
        $this->subject->recordSuccess($this->attempt(
            new UserPasswordState(lockout: new LockoutState(lockedAt: $this->minutesAgo(120))),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    duration: 3600,
                ),
            ),
        ));

        $this->assertWroteAttribute(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME);
    }

    public function test_recordSuccess_logs_the_unlock_its_write_stored(): void
    {
        $this->strategy->storedChange = $this->lockoutEnded();

        $this->subject->recordSuccess($this->attempt(new UserPasswordState()));

        $this->assertEventRecorded(ServerEvent::PasswordPolicyAccountUnlocked);
    }

    public function test_recordSuccess_surfaces_must_change(): void
    {
        $this->subject->recordSuccess($this->attempt(
            new UserPasswordState(change: new ChangeState(mustChange: true)),
            new PasswordPolicy(
                change: new PasswordChangeRules(mustChange: true),
            ),
        ));

        self::assertSame(
            PwdPolicyError::CHANGE_AFTER_RESET,
            $this->context->getOutcome()?->errorCode,
        );
        $this->assertEventRecorded(ServerEvent::PasswordPolicyMustChange);
    }

    public function test_recordFailure_reports_no_lock_its_state_could_not_store(): void
    {
        $this->strategy->storedChange = $this->lockoutBegun();

        $this->unstoredGuard()->recordFailure($this->attemptAtThreshold());

        self::assertNull($this->context->getOutcome());
        $this->assertNoEventRecorded(ServerEvent::PasswordPolicyAccountLocked);
    }

    public function test_recordFailure_still_delays_a_bind_its_state_could_not_store(): void
    {
        $this->unstoredGuard()->recordFailure($this->attempt(
            new UserPasswordState(),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 5,
                    minDelay: 2,
                    maxDelay: 8,
                ),
            ),
        ));

        self::assertSame(
            [2.0],
            $this->sleeper->durations,
        );
    }

    public function test_recordSuccess_still_refuses_an_expired_password_its_state_could_not_store(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->unstoredGuard()->recordSuccess($this->attempt(
            new UserPasswordState(expiration: new ExpirationState(changedAt: $this->minutesAgo(120))),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(maxAge: 3600),
            ),
        ));
    }

    public function test_recordSuccess_reports_no_grace_login_its_state_could_not_store(): void
    {
        $this->unstoredGuard()->recordSuccess($this->attempt(
            new UserPasswordState(expiration: new ExpirationState(changedAt: $this->minutesAgo(120))),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(
                    maxAge: 3600,
                    graceAuthnLimit: 3,
                ),
            ),
        ));

        self::assertNull($this->context->getOutcome()?->graceRemaining);
        $this->assertNoEventRecorded(ServerEvent::PasswordPolicyGraceLogin);
    }

    public function test_recordSuccess_reports_no_unlock_its_state_could_not_store(): void
    {
        $this->strategy->storedChange = $this->lockoutEnded();

        $this->unstoredGuard()->recordSuccess($this->attempt(
            new UserPasswordState(lockout: new LockoutState(lockedAt: $this->minutesAgo(120))),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    duration: 3600,
                ),
            ),
        ));

        $this->assertNoEventRecorded(ServerEvent::PasswordPolicyAccountUnlocked);
    }

    /**
     * @return array<string, array{AnswerableExceptionInterface, int, list<string>}>
     */
    public static function storageFailureProvider(): array
    {
        $rolledBack = [ServerEvent::PasswordPolicyStateNotRecorded->value];

        return [
            'busy' => [
                new StorageBusyException('The transaction kept conflicting with concurrent writes.'),
                ResultCode::BUSY,
                $rolledBack,
            ],
            'resources exhausted' => [
                new StorageResourceExhaustedException(new RuntimeException('out of memory')),
                ResultCode::BUSY,
                $rolledBack,
            ],
            'schema changed' => [
                new OutdatedSchemaException(),
                ResultCode::UNAVAILABLE,
                $rolledBack,
            ],
            'connection lost' => [
                new StorageIoException('The write was not carried out.'),
                ResultCode::UNAVAILABLE,
                [],
            ],
        ];
    }

    /**
     * @param list<string> $events
     */
    #[DataProvider('storageFailureProvider')]
    public function test_recordFailure_refuses_with_the_storage_answer_when_the_storage_fails(
        AnswerableExceptionInterface $failure,
        int $code,
        array $events,
    ): void {
        $this->assertStorageFailureRefuses(
            $failure,
            $code,
            $events,
            fn(PasswordPolicyBindGuard $guard) => $guard->recordFailure($this->attemptAtThreshold()),
        );
    }

    /**
     * @param list<string> $events
     */
    #[DataProvider('storageFailureProvider')]
    public function test_recordSuccess_refuses_with_the_storage_answer_when_the_storage_fails(
        AnswerableExceptionInterface $failure,
        int $code,
        array $events,
    ): void {
        $this->assertStorageFailureRefuses(
            $failure,
            $code,
            $events,
            fn(PasswordPolicyBindGuard $guard) => $guard->recordSuccess($this->attempt(new UserPasswordState())),
        );
    }

    /**
     * @param list<string> $events
     * @param callable(PasswordPolicyBindGuard): void $record
     */
    private function assertStorageFailureRefuses(
        AnswerableExceptionInterface $failure,
        int $code,
        array $events,
        callable $record,
    ): void {
        $failing = $this->createMock(PasswordPolicyBindStrategyInterface::class);
        $failing->method('record')->willThrowException($failure);
        $refusal = null;

        try {
            $record($this->guardOver($failing));
        } catch (OperationException $e) {
            $refusal = $e;
        }

        self::assertSame(
            [
                $code,
                $failure->getDiagnostic(),
                $failure,
                $events,
                [],
                null,
            ],
            [
                $refusal?->getCode(),
                $refusal?->getMessage(),
                $refusal?->getPrevious(),
                $this->logger->events(),
                $this->sleeper->durations,
                $this->context->getOutcome(),
            ],
        );
    }

    private function attempt(
        UserPasswordState $state,
        PasswordPolicy $policy = new PasswordPolicy(),
        ?TokenInterface $actor = null,
    ): PasswordBindAttempt {
        return new PasswordBindAttempt(
            name: 'foo',
            dn: new Dn(self::DN),
            uuid: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
            state: $state,
            policy: $policy,
            actor: $actor,
        );
    }

    private function attemptAtThreshold(?TokenInterface $actor = null): PasswordBindAttempt
    {
        return $this->attempt(
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                $this->minutesAgo(3),
                $this->minutesAgo(2),
            ])),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 3,
                ),
            ),
            $actor,
        );
    }

    /**
     * The guard over the default strategy, reporting a lock's reason in the response control.
     */
    private function reportingGuard(): PasswordPolicyBindGuard
    {
        return $this->guardOver(
            $this->strategy,
            true,
        );
    }

    private function disabledEntry(): Entry
    {
        return Entry::fromArray(
            self::DN,
            [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
        );
    }

    /**
     * A guard over a strategy that decides each bind but stores none of it, reporting a lock's reason.
     */
    private function unstoredGuard(): PasswordPolicyBindGuard
    {
        $unstoring = $this->createMock(PasswordPolicyBindStrategyInterface::class);
        $unstoring->method('record')->willReturnCallback(
            function (
                PasswordBindAttempt $attempt,
                callable $decide,
            ): RecordedOutcome {
                $recorded = $decide($attempt->state);

                if (!$recorded instanceof RecordedOutcome) {
                    throw new LogicException('The decide callback must return a RecordedOutcome.');
                }

                return $recorded
                    ->withAccountChange($this->strategy->storedChange)
                    ->unstored();
            },
        );

        return $this->guardOver(
            $unstoring,
            true,
        );
    }

    private function guardOver(
        PasswordPolicyBindStrategyInterface $strategy,
        bool $reportAccountLock = false,
    ): PasswordPolicyBindGuard {
        $eventLogger = new EventLogger(
            $this->logger,
            EventLogPolicy::all(),
        );

        return new PasswordPolicyBindGuard(
            $this->failureRecorder,
            $this->successRecorder,
            $strategy,
            new BindOutcomeReporter(
                $this->context,
                $eventLogger,
                new AccountChangeReporter($eventLogger),
                $reportAccountLock,
            ),
            $this->sleeper,
            $this->fromContainer(
                AccountStateEvaluator::class,
                [ClockInterface::class => $this->clock],
            ),
        );
    }

    private function lockoutBegun(): AccountStateChange
    {
        return new AccountStateChange(
            [],
            ['20260520115900Z'],
            AccountChangeReason::Failures,
            AccountChangeReason::Expired,
        );
    }

    private function lockoutEnded(): AccountStateChange
    {
        return new AccountStateChange(
            ['20260520095900Z'],
            [],
            AccountChangeReason::Failures,
            AccountChangeReason::Expired,
        );
    }

    private function minutesAgo(int $minutes): DateTimeImmutable
    {
        return $this->clock
            ->now()
            ->sub(new DateInterval(sprintf('PT%dM', $minutes)));
    }

    private function assertWroteAttribute(string $name): void
    {
        self::assertTrue(
            $this->wroteAttribute($name),
            sprintf('Expected a system write touching "%s".', $name),
        );
    }

    private function wroteAttribute(string $name): bool
    {
        foreach ($this->strategy->recordedChanges->changes as $change) {
            if (strcasecmp($change->getAttribute()->getName(), $name) === 0) {
                return true;
            }
        }

        return false;
    }

    private function assertEventRecorded(ServerEvent $event): void
    {
        self::assertContains(
            $event->value,
            $this->recordedEvents(),
        );
    }

    private function assertNoEventRecorded(ServerEvent $event): void
    {
        self::assertNotContains(
            $event->value,
            $this->recordedEvents(),
        );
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
