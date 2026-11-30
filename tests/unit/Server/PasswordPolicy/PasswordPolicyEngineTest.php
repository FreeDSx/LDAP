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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy;

use DateInterval;
use DateTimeImmutable;
use DateTimeZone;
use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Clock\ClockInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\FailureLockout;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeConstraint;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeConstraintChain;
use FreeDSx\Ldap\Server\PasswordPolicy\HistoryEntry;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyEngine;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordPolicyOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordChangeRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordExpirationRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\OperationalChanges;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordQualityRules;
use FreeDSx\Ldap\Server\PasswordPolicy\UniquePolicyTimeFactory;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Server\PasswordPolicy\RecordingPasswordChangeConstraint;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class PasswordPolicyEngineTest extends TestCase
{
    use ServerContainerTrait;

    private const NOW = '2026-05-20T12:00:00Z';

    private FrozenClock $clock;

    private UniquePolicyTimeFactory&MockObject $uniqueTimes;

    private FailureLockout $lockout;

    private PasswordPolicyEngine $subject;

    protected function setUp(): void
    {
        $this->clock = FrozenClock::fromString(self::NOW);
        $this->uniqueTimes = $this->createMock(UniquePolicyTimeFactory::class);
        $this->lockout = $this->fromContainer(
            FailureLockout::class,
            [ClockInterface::class => $this->clock],
        );

        // Return the plain frozen instant so generated failure/grace values are the second stamped with .000000.
        $this->uniqueTimes
            ->method('next')
            ->willReturnCallback(fn(): DateTimeImmutable => $this->clock->now());

        $this->subject = new PasswordPolicyEngine(
            clock: $this->clock,
            changeConstraints: new PasswordChangeConstraintChain([]),
            uniqueTimes: $this->uniqueTimes,
            lockout: $this->lockout,
        );
    }

    public function test_evaluatePreBind_unlocked_account_allows(): void
    {
        $outcome = $this->subject->evaluatePreBind(
            new UserPasswordState(),
            new PasswordPolicy(),
        );

        self::assertFalse($outcome->denied);
    }

    public function test_evaluatePreBind_permanently_locked_denies(): void
    {
        $outcome = $this->subject->evaluatePreBind(
            new UserPasswordState(permanentlyLocked: true),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    duration: 3600,
                ),
            ),
        );

        self::assertTrue($outcome->denied);
        self::assertSame(
            PwdPolicyError::ACCOUNT_LOCKED,
            $outcome->errorCode,
        );
        self::assertSame(
            ResultCode::INVALID_CREDENTIALS,
            $outcome->ldapResultCode,
        );
    }

    public function test_evaluatePreBind_locked_without_duration_denies(): void
    {
        $outcome = $this->subject->evaluatePreBind(
            new UserPasswordState(accountLockedAt: $this->minutesAgo(5)),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(enabled: true),
            ),
        );

        self::assertTrue($outcome->denied);
        self::assertSame(
            PwdPolicyError::ACCOUNT_LOCKED,
            $outcome->errorCode,
        );
    }

    public function test_evaluatePreBind_locked_within_duration_denies(): void
    {
        $outcome = $this->subject->evaluatePreBind(
            new UserPasswordState(accountLockedAt: $this->minutesAgo(5)),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    duration: 3600,
                ),
            ),
        );

        self::assertTrue($outcome->denied);
    }

    public function test_evaluatePreBind_locked_exactly_the_duration_ago_allows(): void
    {
        $outcome = $this->subject->evaluatePreBind(
            new UserPasswordState(accountLockedAt: $this->clock->now()->modify('-3600 seconds')),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    duration: 3600,
                ),
            ),
        );

        self::assertFalse($outcome->denied);
    }

    public function test_evaluatePreBind_locked_past_duration_allows(): void
    {
        $outcome = $this->subject->evaluatePreBind(
            new UserPasswordState(accountLockedAt: $this->minutesAgo(120)),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    duration: 3600,
                ),
            ),
        );

        self::assertFalse($outcome->denied);
    }

    public function test_evaluatePreBind_idle_account_is_locked(): void
    {
        $outcome = $this->subject->evaluatePreBind(
            new UserPasswordState(
                changedAt: $this->minutesAgo(120),
                lastSuccess: $this->minutesAgo(120),
            ),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(maxIdle: 3600),
            ),
        );

        self::assertTrue($outcome->denied);
        self::assertSame(
            PwdPolicyError::ACCOUNT_LOCKED,
            $outcome->errorCode,
        );
    }

    /**
     * §7.1 locks on reaching pwdMaxIdle, so the boundary second is already too idle.
     */
    public function test_evaluatePreBind_idle_locks_exactly_at_max_idle(): void
    {
        $outcome = $this->subject->evaluatePreBind(
            new UserPasswordState(lastSuccess: $this->minutesAgo(60)),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(maxIdle: 3600),
            ),
        );

        self::assertTrue($outcome->denied);
    }

    public function test_every_pre_bind_refusal_answers_like_a_wrong_password(): void
    {
        $refusals = [
            'locked' => [
                new UserPasswordState(permanentlyLocked: true),
                new PasswordPolicy(lockout: new PasswordLockoutRules(enabled: true)),
            ],
            'idle' => [
                new UserPasswordState(lastSuccess: $this->minutesAgo(120)),
                new PasswordPolicy(expiration: new PasswordExpirationRules(maxIdle: 3600)),
            ],
            'not yet valid' => [
                new UserPasswordState(startTime: $this->clock->now()->add(new DateInterval('PT1H'))),
                new PasswordPolicy(),
            ],
            'no longer valid' => [
                new UserPasswordState(endTime: $this->clock->now()),
                new PasswordPolicy(),
            ],
        ];

        foreach ($refusals as $refusal => [$state, $policy]) {
            $outcome = $this->subject->evaluatePreBind(
                $state,
                $policy,
            );

            self::assertSame(
                [true, ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.'],
                [$outcome->denied, $outcome->ldapResultCode, $outcome->diagnostic],
                $refusal,
            );
        }
    }

    /**
     * §7.1 locks when the current time reaches pwdEndTime, not the second after it.
     */
    public function test_evaluatePreBind_denies_exactly_at_the_end_time(): void
    {
        $outcome = $this->subject->evaluatePreBind(
            new UserPasswordState(endTime: $this->clock->now()),
            new PasswordPolicy(),
        );

        self::assertTrue($outcome->denied);
        self::assertSame(
            PwdPolicyError::PASSWORD_EXPIRED,
            $outcome->errorCode,
        );
    }

    /**
     * draft-behera-11 §7.1 counts idleness from pwdLastSuccess, so changing the password does not refresh it.
     */
    public function test_evaluatePreBind_idle_baseline_ignores_a_recent_password_change(): void
    {
        $outcome = $this->subject->evaluatePreBind(
            new UserPasswordState(
                changedAt: $this->minutesAgo(1),
                lastSuccess: $this->minutesAgo(120),
            ),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(maxIdle: 3600),
            ),
        );

        self::assertTrue($outcome->denied);
    }

    /**
     * §7.1 falls back to pwdChangedTime only when no successful bind has been recorded.
     */
    public function test_evaluatePreBind_idle_baseline_falls_back_to_the_change_time(): void
    {
        $outcome = $this->subject->evaluatePreBind(
            new UserPasswordState(changedAt: $this->minutesAgo(1)),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(maxIdle: 3600),
            ),
        );

        self::assertFalse($outcome->denied);
    }

    public function test_a_lock_takes_the_time_of_a_failure_moved_to_the_next_microsecond(): void
    {
        $engine = new PasswordPolicyEngine(
            clock: $this->clock,
            changeConstraints: new PasswordChangeConstraintChain([]),
            uniqueTimes: UniquePolicyTimeFactory::afterNewest($this->clock),
            lockout: $this->lockout,
        );

        $result = $engine->recordBindFailure(
            new UserPasswordState(failureTimes: [$this->clock->now()]),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 2,
                ),
            ),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now()->modify('+1 microsecond'))],
            $this->findChange(
                $result->changes->changes,
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            )->getAttribute()->getValues(),
        );
    }

    public function test_a_lock_takes_the_current_time_when_the_failure_is_stamped_past_a_later_one(): void
    {
        $engine = new PasswordPolicyEngine(
            clock: $this->clock,
            changeConstraints: new PasswordChangeConstraintChain([]),
            uniqueTimes: UniquePolicyTimeFactory::afterNewest($this->clock),
            lockout: $this->lockout,
        );

        $result = $engine->recordBindFailure(
            new UserPasswordState(failureTimes: [
                $this->clock->now()->modify('+20 seconds'),
                $this->clock->now()->modify('+21 seconds'),
            ]),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 3,
                ),
            ),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now())],
            $this->findChange(
                $result->changes->changes,
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            )->getAttribute()->getValues(),
        );
    }

    public function test_recordBindFailure_appends_failure_time(): void
    {
        $result = $this->subject->recordBindFailure(
            new UserPasswordState(),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 3,
                ),
            ),
        );

        self::assertFalse($result->outcome->denied);
        $change = $this->findChange(
            $result->changes->changes,
            PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
        );
        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now())],
            $change->getAttribute()->getValues(),
        );
    }

    public function test_recordBindFailure_trims_failures_outside_interval(): void
    {
        $stale = $this->minutesAgo(120);
        $recent = $this->minutesAgo(2);

        $result = $this->subject->recordBindFailure(
            new UserPasswordState(failureTimes: [
                $stale,
                $recent,
            ]),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 5,
                    failureCountInterval: 3600,
                ),
            ),
        );

        $change = $this->findChange(
            $result->changes->changes,
            PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
        );
        self::assertSame(
            [
                GeneralizedTime::formatWithFraction($recent),
                GeneralizedTime::formatWithFraction($this->clock->now()),
            ],
            $change->getAttribute()->getValues(),
        );
    }

    public function test_recordBindFailure_keeps_only_the_newest_failures_when_nothing_else_bounds_them(): void
    {
        $result = $this->subject->recordBindFailure(
            new UserPasswordState(failureTimes: $this->failuresMinutesAgo(40)),
            new PasswordPolicy(lockout: new PasswordLockoutRules()),
        );
        $values = $this->findChange(
            $result->changes->changes,
            PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
        )->getAttribute()->getValues();

        self::assertCount(16, $values);
        self::assertSame(
            GeneralizedTime::formatWithFraction($this->clock->now()),
            $values[15],
        );
        self::assertSame(
            GeneralizedTime::formatWithFraction($this->minutesAgo(15)),
            $values[0],
        );
    }

    public function test_recordBindFailure_keeps_enough_failures_for_a_lockout_threshold_above_the_default(): void
    {
        $result = $this->subject->recordBindFailure(
            new UserPasswordState(failureTimes: $this->failuresMinutesAgo(40)),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 25,
                ),
            ),
        );

        self::assertCount(
            25,
            $this->findChange(
                $result->changes->changes,
                PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
            )->getAttribute()->getValues(),
        );
    }

    public function test_recordBindFailure_keeps_what_the_policy_asks_it_to_record(): void
    {
        $result = $this->subject->recordBindFailure(
            new UserPasswordState(failureTimes: $this->failuresMinutesAgo(40)),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(maxRecordedFailure: 3),
            ),
        );

        self::assertCount(
            3,
            $this->findChange(
                $result->changes->changes,
                PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
            )->getAttribute()->getValues(),
        );
    }

    public function test_recordBindFailure_at_threshold_trips_lockout(): void
    {
        $result = $this->subject->recordBindFailure(
            new UserPasswordState(failureTimes: [
                $this->minutesAgo(3),
                $this->minutesAgo(2),
            ]),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 3,
                ),
            ),
        );

        self::assertTrue($result->outcome->denied);
        self::assertSame(
            PwdPolicyError::ACCOUNT_LOCKED,
            $result->outcome->errorCode,
        );
        $lockChange = $this->findChange(
            $result->changes->changes,
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        );
        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now())],
            $lockChange->getAttribute()->getValues(),
        );
    }

    public function test_recordBindFailure_below_threshold_does_not_lock(): void
    {
        $result = $this->subject->recordBindFailure(
            new UserPasswordState(failureTimes: [$this->minutesAgo(2)]),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 3,
                ),
            ),
        );

        self::assertFalse($result->outcome->denied);
        self::assertNull($this->findChangeOrNull(
            $result->changes->changes,
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        ));
    }

    public function test_recordBindFailure_lockout_disabled_never_trips(): void
    {
        $result = $this->subject->recordBindFailure(
            new UserPasswordState(failureTimes: [
                $this->minutesAgo(3),
                $this->minutesAgo(2),
            ]),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: false,
                    maxFailure: 3,
                ),
            ),
        );

        self::assertFalse($result->outcome->denied);
        self::assertNull($this->findChangeOrNull(
            $result->changes->changes,
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        ));
    }

    public function test_recordBindFailure_already_locked_does_not_re_lock(): void
    {
        $result = $this->subject->recordBindFailure(
            new UserPasswordState(
                accountLockedAt: $this->minutesAgo(5),
                failureTimes: [
                    $this->minutesAgo(3),
                    $this->minutesAgo(2),
                ],
            ),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 3,
                ),
            ),
        );

        self::assertFalse($result->outcome->denied);
        self::assertNull($this->findChangeOrNull(
            $result->changes->changes,
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        ));
    }

    public function test_recordBindFailure_first_failure_delays_by_min_delay(): void
    {
        $result = $this->subject->recordBindFailure(
            new UserPasswordState(),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    minDelay: 2,
                    maxDelay: 60,
                ),
            ),
        );

        self::assertSame(
            2.0,
            $result->delaySeconds,
        );
    }

    public function test_recordBindFailure_delay_doubles_with_each_failure(): void
    {
        $result = $this->subject->recordBindFailure(
            new UserPasswordState(failureTimes: [
                $this->minutesAgo(3),
                $this->minutesAgo(2),
            ]),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    minDelay: 2,
                    maxDelay: 60,
                ),
            ),
        );

        self::assertSame(
            8.0,
            $result->delaySeconds,
        );
    }

    public function test_recordBindFailure_delay_is_capped_at_max_delay(): void
    {
        $result = $this->subject->recordBindFailure(
            new UserPasswordState(failureTimes: [
                $this->minutesAgo(6),
                $this->minutesAgo(5),
                $this->minutesAgo(4),
                $this->minutesAgo(3),
                $this->minutesAgo(2),
            ]),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    minDelay: 5,
                    maxDelay: 20,
                ),
            ),
        );

        self::assertSame(
            20.0,
            $result->delaySeconds,
        );
    }

    public function test_recordBindFailure_no_delay_when_delays_unset(): void
    {
        $result = $this->subject->recordBindFailure(
            new UserPasswordState(),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 3,
                ),
            ),
        );

        self::assertSame(
            0.0,
            $result->delaySeconds,
        );
    }

    public function test_recordBindFailure_no_delay_when_max_delay_unset(): void
    {
        $result = $this->subject->recordBindFailure(
            new UserPasswordState(),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    minDelay: 5,
                ),
            ),
        );

        self::assertSame(
            0.0,
            $result->delaySeconds,
        );
    }

    public function test_recordBindSuccess_stamps_last_success_to_the_microsecond(): void
    {
        $this->clock->setTo(GeneralizedTime::parse('20260520120000.123456Z'));

        $result = $this->subject->recordBindSuccess(
            new UserPasswordState(),
            new PasswordPolicy(),
        );

        self::assertFalse($result->outcome->denied);
        self::assertSame(
            '20260520120000.123456Z',
            $this->findChange(
                $result->changes->changes,
                PasswordPolicyOid::NAME_PWD_LAST_SUCCESS,
            )->getAttribute()->firstValue(),
        );
    }

    public function test_recordBindSuccess_clears_prior_failures_and_lock(): void
    {
        $result = $this->subject->recordBindSuccess(
            new UserPasswordState(
                accountLockedAt: $this->minutesAgo(120),
                failureTimes: [$this->minutesAgo(5)],
            ),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    duration: 3600,
                ),
            ),
        );

        self::assertTrue($this->findChange(
            $result->changes->changes,
            PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
        )->isReset());
        self::assertTrue($this->findChange(
            $result->changes->changes,
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        )->isReset());
    }

    public function test_recordBindSuccess_does_not_clear_permanent_lock(): void
    {
        $result = $this->subject->recordBindSuccess(
            new UserPasswordState(permanentlyLocked: true),
            new PasswordPolicy(),
        );

        self::assertNull($this->findChangeOrNull(
            $result->changes->changes,
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        ));
    }

    public function test_recordBindSuccess_expired_with_no_grace_denies(): void
    {
        $result = $this->subject->recordBindSuccess(
            new UserPasswordState(changedAt: $this->minutesAgo(120)),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(maxAge: 3600),
            ),
        );

        self::assertTrue($result->outcome->denied);
        self::assertSame(
            PwdPolicyError::PASSWORD_EXPIRED,
            $result->outcome->errorCode,
        );
        self::assertTrue($result->changes->isEmpty());
    }

    public function test_recordBindSuccess_expired_within_grace_returns_remaining(): void
    {
        $result = $this->subject->recordBindSuccess(
            new UserPasswordState(changedAt: $this->minutesAgo(120)),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(
                    maxAge: 3600,
                    graceAuthnLimit: 3,
                ),
            ),
        );

        self::assertFalse($result->outcome->denied);
        self::assertSame(
            2,
            $result->outcome->graceRemaining,
        );
        $graceChange = $this->findChange(
            $result->changes->changes,
            PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
        );
        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now())],
            $graceChange->getAttribute()->getValues(),
        );
    }

    public function test_recordBindSuccess_within_warning_returns_seconds_remaining(): void
    {
        $result = $this->subject->recordBindSuccess(
            new UserPasswordState(changedAt: $this->minutesAgo(50)),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(
                    maxAge: 3600,
                    expireWarning: 1200,
                ),
            ),
        );

        self::assertFalse($result->outcome->denied);
        self::assertSame(
            600,
            $result->outcome->timeBeforeExpiration,
        );
    }

    public function test_recordBindSuccess_outside_warning_window_returns_null(): void
    {
        $result = $this->subject->recordBindSuccess(
            new UserPasswordState(changedAt: $this->minutesAgo(10)),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(
                    maxAge: 3600,
                    expireWarning: 600,
                ),
            ),
        );

        self::assertNull($result->outcome->timeBeforeExpiration);
    }

    public function test_recordBindSuccess_must_change_propagates_error_code(): void
    {
        $result = $this->subject->recordBindSuccess(
            new UserPasswordState(mustChange: true),
            new PasswordPolicy(
                change: new PasswordChangeRules(mustChange: true),
            ),
        );

        self::assertFalse($result->outcome->denied);
        self::assertSame(
            PwdPolicyError::CHANGE_AFTER_RESET,
            $result->outcome->errorCode,
        );
    }

    /**
     * draft-behera-11 §7.2 needs both flags, so clearing pwdMustChange releases an entry still marked pwdReset.
     */
    public function test_recordBindSuccess_ignores_pwd_reset_when_the_policy_does_not_require_a_change(): void
    {
        $result = $this->subject->recordBindSuccess(
            new UserPasswordState(mustChange: true),
            new PasswordPolicy(),
        );

        self::assertNull($result->outcome->errorCode);
    }

    public function test_evaluatePasswordChange_delegates_to_constraint_chain(): void
    {
        $deny = PasswordPolicyOutcome::deny(
            PwdPolicyError::PASSWORD_TOO_SHORT,
            ResultCode::CONSTRAINT_VIOLATION,
            'denied',
        );
        $engine = $this->engineWith($this->stubConstraint($deny));

        $outcome = $engine->evaluatePasswordChange($this->changeAttempt());

        self::assertSame(
            $deny,
            $outcome,
        );
    }

    public function test_evaluatePasswordChange_chain_null_returns_allow(): void
    {
        $outcome = $this
            ->engineWith($this->stubConstraint(null))
            ->evaluatePasswordChange($this->changeAttempt());

        self::assertFalse($outcome->denied);
    }

    public function test_evaluatePasswordChange_passes_attempt_through(): void
    {
        $state = new UserPasswordState();
        $policy = new PasswordPolicy();
        $constraint = new RecordingPasswordChangeConstraint();

        $given = $this->changeAttempt(
            state: $state,
            policy: $policy,
            oldPassword: 'oldpw',
            isSelf: false,
        );

        $this->engineWith($constraint)->evaluatePasswordChange($given);

        self::assertSame(
            [$given],
            $constraint->invocations,
        );
    }

    public function test_recordPasswordChange_stamps_changed_time(): void
    {
        $changes = $this->subject->recordPasswordChange(
            ['{BCRYPT}hashed'],
            new UserPasswordState(),
            new PasswordPolicy(),
        );

        $change = $this->findChange(
            $changes->changes,
            PasswordPolicyOid::NAME_PWD_CHANGED_TIME,
        );
        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now())],
            $change->getAttribute()->getValues(),
        );
    }

    public function test_recordPasswordChange_stamps_changed_time_to_the_microsecond(): void
    {
        $this->clock->setTo(new DateTimeImmutable('2026-05-20T12:00:00.123456Z'));

        $changes = $this->subject->recordPasswordChange(
            ['{BCRYPT}hashed'],
            new UserPasswordState(),
            new PasswordPolicy(),
        );

        self::assertSame(
            ['20260520120000.123456Z'],
            $this->findChange(
                $changes->changes,
                PasswordPolicyOid::NAME_PWD_CHANGED_TIME,
            )->getAttribute()->getValues(),
        );
    }

    public function test_recordPasswordChange_zero_history_emits_no_history_change(): void
    {
        $changes = $this->subject->recordPasswordChange(
            ['{BCRYPT}hashed'],
            new UserPasswordState(),
            new PasswordPolicy(
                quality: new PasswordQualityRules(inHistory: 0),
            ),
        );

        self::assertNull($this->findChangeOrNull(
            $changes->changes,
            PasswordPolicyOid::NAME_PWD_HISTORY,
        ));
    }

    public function test_recordPasswordChange_prepends_and_trims_history(): void
    {
        $oldest = $this->historyEntry(
            $this->minutesAgo(180),
            '{BCRYPT}old1',
        );
        $newer = $this->historyEntry(
            $this->minutesAgo(60),
            '{BCRYPT}old2',
        );

        $changes = $this->subject->recordPasswordChange(
            ['{BCRYPT}replaced'],
            new UserPasswordState(history: [
                $newer,
                $oldest,
            ]),
            new PasswordPolicy(
                quality: new PasswordQualityRules(inHistory: 2),
            ),
        );

        $historyChange = $this->findChange(
            $changes->changes,
            PasswordPolicyOid::NAME_PWD_HISTORY,
        );
        $values = $historyChange->getAttribute()->getValues();
        self::assertCount(
            2,
            $values,
        );
        self::assertStringContainsString(
            '{BCRYPT}replaced',
            $values[0],
        );
        self::assertStringContainsString(
            '{BCRYPT}old2',
            $values[1],
        );
    }

    public function test_recordPasswordChange_clears_must_change_failure_and_lock(): void
    {
        $changes = $this->subject->recordPasswordChange(
            ['{BCRYPT}hashed'],
            new UserPasswordState(
                accountLockedAt: $this->minutesAgo(5),
                failureTimes: [$this->minutesAgo(2)],
                graceUseTimes: [$this->minutesAgo(1)],
                mustChange: true,
            ),
            new PasswordPolicy(),
        );

        self::assertTrue($this->findChange(
            $changes->changes,
            PasswordPolicyOid::NAME_PWD_RESET,
        )->isReset());
        self::assertTrue($this->findChange(
            $changes->changes,
            PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
        )->isReset());
        self::assertTrue($this->findChange(
            $changes->changes,
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        )->isReset());
        self::assertTrue($this->findChange(
            $changes->changes,
            PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
        )->isReset());
    }

    public function test_recordPasswordChange_clean_state_emits_only_changed_time(): void
    {
        $changes = $this->subject->recordPasswordChange(
            ['{BCRYPT}hashed'],
            new UserPasswordState(),
            new PasswordPolicy(
                quality: new PasswordQualityRules(inHistory: 0),
            ),
        );

        self::assertCount(
            1,
            $changes->changes,
        );
        self::assertSame(
            PasswordPolicyOid::NAME_PWD_CHANGED_TIME,
            $changes->changes[0]->getAttribute()->getName(),
        );
    }

    public function test_record_forwarded_state_unions_failures_and_derives_lockout(): void
    {
        $existing = $this->clock->now()->modify('-1 minute');
        $forwarded = $this->clock->now();
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(failureTimes: [$existing]),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 2,
            )),
            new UserPasswordState(failureTimes: [$forwarded]),
        );

        $byAttribute = $this->changesByAttribute($changes);

        self::assertCount(
            2,
            $byAttribute['pwdFailureTime'],
        );
        self::assertNotSame(
            [],
            $byAttribute['pwdAccountLockedTime'],
        );
    }

    public function test_a_forwarded_lock_takes_the_time_of_the_failure_that_trips_it(): void
    {
        $this->clock->setTo(GeneralizedTime::parse('20260520120000.123456Z'));

        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(failureTimes: [GeneralizedTime::parse('20260520115950.250000Z')]),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 2,
            )),
            new UserPasswordState(failureTimes: [
                GeneralizedTime::parse('20260520115959.750000Z'),
                GeneralizedTime::parse('20260520115955.500000Z'),
            ]),
        );

        self::assertSame(
            ['20260520115955.500000Z'],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_late_success_after_the_tripping_failure_ends_the_lock_a_forward_set(): void
    {
        $policy = new PasswordPolicy(lockout: new PasswordLockoutRules(
            enabled: true,
            duration: 600,
            maxFailure: 2,
            failureCountInterval: 60,
        ));
        $failures = [
            GeneralizedTime::parse('20260520115959.000000Z'),
            GeneralizedTime::parse('20260520115959.250000Z'),
        ];
        $this->clock->setTo(GeneralizedTime::parse('20260520120000.500000Z'));
        $locking = $this->subject->recordForwardedState(
            new UserPasswordState(),
            $policy,
            new UserPasswordState(failureTimes: $failures),
        );
        $lockedAt = GeneralizedTime::parse($this->changesByAttribute($locking)['pwdAccountLockedTime'][0]);

        $this->clock->setTo(GeneralizedTime::parse('20260520120130.000000Z'));
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(
                accountLockedAt: $lockedAt,
                failureTimes: $failures,
            ),
            $policy,
            new UserPasswordState(lastSuccess: GeneralizedTime::parse('20260520115959.750000Z')),
        );

        self::assertSame(
            [],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'] ?? null,
        );
    }

    public function test_a_forward_is_bounded_by_the_record_limit(): void
    {
        $forwarded = [];
        for ($i = 40; $i > 0; $i--) {
            $forwarded[] = $this->clock->now()->modify("-{$i} seconds");
        }

        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(),
            new PasswordPolicy(lockout: new PasswordLockoutRules()),
            new UserPasswordState(failureTimes: $forwarded),
        );

        self::assertCount(
            16,
            $this->changesByAttribute($changes)['pwdFailureTime'],
        );
    }

    public function test_a_forward_beyond_the_record_limit_keeps_the_newest(): void
    {
        $newest = $this->clock->now();
        $oldest = $this->clock->now()->modify('-1 hour');

        // Newest first, since a forwarded set arrives in no guaranteed order.
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(maxRecordedFailure: 1)),
            new UserPasswordState(failureTimes: [$newest, $oldest]),
        );

        $retained = $this->changesByAttribute($changes)['pwdFailureTime'];

        self::assertSame(
            [GeneralizedTime::formatWithFraction($newest)],
            $retained,
        );
    }

    public function test_record_forwarded_state_dedups_a_resent_value(): void
    {
        $existing = $this->clock->now()->modify('-1 minute');
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(failureTimes: [$existing]),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 3,
            )),
            new UserPasswordState(failureTimes: [$existing]),
        );

        $byAttribute = $this->changesByAttribute($changes);

        self::assertCount(
            1,
            $byAttribute['pwdFailureTime'],
        );
        self::assertArrayNotHasKey(
            'pwdAccountLockedTime',
            $byAttribute,
        );
    }

    public function test_a_forwarded_success_clears_the_failures_it_supersedes(): void
    {
        $beforeSuccess = $this->clock->now()->modify('-2 minutes');
        $success = GeneralizedTime::parse('20260520115900.250000Z');
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(failureTimes: [$beforeSuccess]),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 2,
            )),
            new UserPasswordState(lastSuccess: $success),
        );

        $byAttribute = $this->changesByAttribute($changes);

        self::assertSame(
            [],
            $byAttribute['pwdFailureTime'],
        );
        self::assertSame(
            ['20260520115900.250000Z'],
            $byAttribute['pwdLastSuccess'],
        );
    }

    public function test_a_forwarded_success_clears_a_failure_at_the_same_instant(): void
    {
        $success = GeneralizedTime::parse('20260520115900.250000Z');
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 2,
            )),
            new UserPasswordState(
                failureTimes: [
                    $success,
                    $success->modify('+1 microsecond'),
                ],
                lastSuccess: $success,
            ),
        );

        self::assertSame(
            ['20260520115900.250001Z'],
            $this->changesByAttribute($changes)['pwdFailureTime'],
        );
    }

    public function test_a_forwarded_success_at_the_instant_of_the_lock_ends_it(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(
                accountLockedAt: $this->clock->now()->modify('-30 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-50 seconds'),
                    $this->clock->now()->modify('-40 seconds'),
                    $this->clock->now()->modify('-30 seconds'),
                ],
            ),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 3,
                failureCountInterval: 20,
            )),
            new UserPasswordState(lastSuccess: $this->clock->now()->modify('-30 seconds')),
        );

        self::assertSame(
            [],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_forwarded_success_keeps_later_failures_locked(): void
    {
        $beforeSuccess = $this->clock->now()->modify('-2 minutes');
        $success = $this->clock->now()->modify('-1 minute');
        $afterSuccess = $this->clock->now();
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(failureTimes: [$beforeSuccess]),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 1,
            )),
            new UserPasswordState(
                failureTimes: [$afterSuccess],
                lastSuccess: $success,
            ),
        );

        $byAttribute = $this->changesByAttribute($changes);

        self::assertCount(
            1,
            $byAttribute['pwdFailureTime'],
        );
        self::assertNotSame(
            [],
            $byAttribute['pwdAccountLockedTime'],
        );
    }

    public function test_a_forwarded_success_clears_a_failure_driven_lock(): void
    {
        $beforeSuccess = $this->clock->now()->modify('-2 minutes');
        $success = $this->clock->now()->modify('-1 minute');
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(
                accountLockedAt: $this->clock->now()->modify('-90 seconds'),
                failureTimes: [$beforeSuccess],
            ),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 2,
            )),
            new UserPasswordState(lastSuccess: $success),
        );

        $byAttribute = $this->changesByAttribute($changes);

        self::assertSame(
            [],
            $byAttribute['pwdFailureTime'],
        );
        self::assertSame(
            [],
            $byAttribute['pwdAccountLockedTime'],
        );
    }

    public function test_a_forward_keeps_a_lock_whose_failures_aged_out_of_the_count_interval(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(
                accountLockedAt: $this->clock->now()->modify('-10 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-12 seconds'),
                    $this->clock->now()->modify('-11 seconds'),
                    $this->clock->now()->modify('-10 seconds'),
                ],
            ),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 3,
                failureCountInterval: 5,
            )),
            new UserPasswordState(failureTimes: [$this->clock->now()]),
        );

        self::assertArrayNotHasKey(
            'pwdAccountLockedTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_a_forwarded_success_from_before_every_failure_of_a_lock_keeps_it(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(
                accountLockedAt: $this->clock->now()->modify('-30 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-50 seconds'),
                    $this->clock->now()->modify('-40 seconds'),
                    $this->clock->now()->modify('-30 seconds'),
                ],
            ),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 3,
            )),
            new UserPasswordState(lastSuccess: $this->clock->now()->modify('-55 seconds')),
        );

        self::assertArrayNotHasKey(
            'pwdAccountLockedTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_a_forwarded_success_between_the_failures_of_a_lock_ends_it(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(
                accountLockedAt: $this->clock->now()->modify('-30 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-50 seconds'),
                    $this->clock->now()->modify('-40 seconds'),
                    $this->clock->now()->modify('-30 seconds'),
                ],
            ),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 3,
            )),
            new UserPasswordState(lastSuccess: $this->clock->now()->modify('-35 seconds')),
        );

        self::assertSame(
            [],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'] ?? null,
        );
    }

    public function test_a_forwarded_success_within_the_count_interval_between_the_failures_of_a_lock_ends_it(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(
                accountLockedAt: $this->clock->now()->modify('-30 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-50 seconds'),
                    $this->clock->now()->modify('-40 seconds'),
                    $this->clock->now()->modify('-30 seconds'),
                ],
            ),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 3,
                failureCountInterval: 60,
            )),
            new UserPasswordState(lastSuccess: $this->clock->now()->modify('-45 seconds')),
        );

        self::assertSame(
            [],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'] ?? null,
        );
    }

    public function test_a_forwarded_success_older_than_the_count_interval_keeps_the_lock(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(
                accountLockedAt: $this->clock->now()->modify('-80 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-100 seconds'),
                    $this->clock->now()->modify('-90 seconds'),
                    $this->clock->now()->modify('-80 seconds'),
                ],
            ),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 3,
                failureCountInterval: 60,
            )),
            new UserPasswordState(lastSuccess: $this->clock->now()->modify('-95 seconds')),
        );

        self::assertArrayNotHasKey(
            'pwdAccountLockedTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_a_forward_clears_a_lock_whose_duration_has_lapsed(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(
                accountLockedAt: $this->clock->now()->modify('-400 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-402 seconds'),
                    $this->clock->now()->modify('-401 seconds'),
                    $this->clock->now()->modify('-400 seconds'),
                ],
            ),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 3,
            )),
            new UserPasswordState(failureTimes: [$this->clock->now()]),
        );

        self::assertSame(
            [],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'] ?? null,
        );
    }

    public function test_a_forward_never_sets_a_lock_that_has_already_lapsed(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(failureTimes: [
                $this->minutesAgo(25),
                $this->minutesAgo(24),
            ]),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 900,
                maxFailure: 3,
            )),
            new UserPasswordState(failureTimes: [
                $this->minutesAgo(23),
                $this->minutesAgo(5),
            ]),
        );

        $byAttribute = $this->changesByAttribute($changes);

        self::assertArrayNotHasKey(
            'pwdAccountLockedTime',
            $byAttribute,
        );
        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->minutesAgo(5))],
            $byAttribute['pwdFailureTime'],
        );
    }

    public function test_a_forward_counts_again_from_the_lapse_of_a_lock_it_would_have_set(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(failureTimes: [
                $this->minutesAgo(25),
                $this->minutesAgo(24),
            ]),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 900,
                maxFailure: 3,
            )),
            new UserPasswordState(failureTimes: [
                $this->minutesAgo(23),
                $this->minutesAgo(5),
                $this->minutesAgo(4),
                $this->minutesAgo(3),
            ]),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->minutesAgo(3))],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_forward_keeps_no_failures_toward_a_lock_that_lapsed_before_it_arrived(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 900,
                maxFailure: 3,
            )),
            new UserPasswordState(failureTimes: [
                $this->minutesAgo(25),
                $this->minutesAgo(24),
                $this->minutesAgo(23),
            ]),
        );

        $byAttribute = $this->changesByAttribute($changes);

        self::assertArrayNotHasKey(
            'pwdAccountLockedTime',
            $byAttribute,
        );
        self::assertSame(
            [],
            $byAttribute['pwdFailureTime'],
        );
    }

    public function test_a_forward_counts_again_after_each_lock_it_would_have_set_lapses(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 30,
                maxFailure: 2,
            )),
            new UserPasswordState(failureTimes: [
                $this->clock->now()->modify('-9 seconds'),
                $this->clock->now()->modify('-150 seconds'),
                $this->clock->now()->modify('-200 seconds'),
                $this->clock->now()->modify('-10 seconds'),
                $this->clock->now()->modify('-149 seconds'),
                $this->clock->now()->modify('-199 seconds'),
            ]),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now()->modify('-9 seconds'))],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_forwarded_failure_during_a_lock_does_not_count_toward_the_next_one(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 120,
                maxFailure: 3,
            )),
            new UserPasswordState(failureTimes: [
                $this->clock->now()->modify('-200 seconds'),
                $this->clock->now()->modify('-199 seconds'),
                $this->clock->now()->modify('-198 seconds'),
                $this->clock->now()->modify('-150 seconds'),
                $this->clock->now()->modify('-60 seconds'),
                $this->clock->now()->modify('-59 seconds'),
            ]),
        );

        self::assertArrayNotHasKey(
            'pwdAccountLockedTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_a_lock_lapses_in_the_whole_second_its_duration_ends(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 30,
                maxFailure: 2,
            )),
            new UserPasswordState(failureTimes: [
                GeneralizedTime::parse('20260520115911.000000Z'),
                GeneralizedTime::parse('20260520115912.700000Z'),
                GeneralizedTime::parse('20260520115942.200000Z'),
                GeneralizedTime::parse('20260520115943.000000Z'),
            ]),
        );

        self::assertSame(
            ['20260520115943.000000Z'],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_late_forward_locks_on_failures_within_the_count_interval_of_each_other(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 2,
                failureCountInterval: 60,
            )),
            new UserPasswordState(failureTimes: [
                $this->clock->now()->modify('-70 seconds'),
                $this->clock->now()->modify('-65 seconds'),
            ]),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now()->modify('-65 seconds'))],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_forward_does_not_count_failures_further_apart_than_the_count_interval(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 2,
                failureCountInterval: 60,
            )),
            new UserPasswordState(failureTimes: [
                $this->clock->now()->modify('-100 seconds'),
                $this->clock->now()->modify('-30 seconds'),
            ]),
        );

        self::assertArrayNotHasKey(
            'pwdAccountLockedTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_a_forward_keeps_the_lock_its_failures_trip_after_they_age_out_of_the_count_interval(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 2,
                failureCountInterval: 60,
            )),
            new UserPasswordState(failureTimes: [
                $this->clock->now()->modify('-100 seconds'),
                $this->clock->now()->modify('-95 seconds'),
                $this->clock->now()->modify('-30 seconds'),
            ]),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now()->modify('-95 seconds'))],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_forward_measures_the_count_interval_between_failures_in_whole_seconds(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 2,
                failureCountInterval: 60,
            )),
            new UserPasswordState(failureTimes: [
                GeneralizedTime::parse('20260520115800.900000Z'),
                GeneralizedTime::parse('20260520115900.100000Z'),
            ]),
        );

        self::assertArrayNotHasKey(
            'pwdAccountLockedTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_failures_after_a_forwarded_success_lock_again_once_the_lock_it_ended_has_lapsed(): void
    {
        $changes = $this->subject->recordForwardedState(
            $this->lockedOnThreeFailuresLongAgo(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 3,
            )),
            new UserPasswordState(
                failureTimes: [
                    $this->clock->now()->modify('-250 seconds'),
                    $this->clock->now()->modify('-240 seconds'),
                    $this->clock->now()->modify('-230 seconds'),
                ],
                lastSuccess: $this->clock->now()->modify('-350 seconds'),
            ),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now()->modify('-230 seconds'))],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_failures_after_a_forwarded_success_that_splits_a_lapsed_lock_count_toward_the_next(): void
    {
        $changes = $this->subject->recordForwardedState(
            $this->lockedOnThreeFailuresLongAgo(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 3,
            )),
            new UserPasswordState(
                failureTimes: [$this->clock->now()->modify('-250 seconds')],
                lastSuccess: $this->clock->now()->modify('-415 seconds'),
            ),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now()->modify('-250 seconds'))],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_forwarded_success_older_than_the_count_interval_that_splits_a_lapsed_lock_keeps_the_later_failures(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(
                accountLockedAt: $this->clock->now()->modify('-80 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-160 seconds'),
                    $this->clock->now()->modify('-90 seconds'),
                    $this->clock->now()->modify('-80 seconds'),
                ],
            ),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 60,
                maxFailure: 3,
                failureCountInterval: 100,
            )),
            new UserPasswordState(
                failureTimes: [$this->clock->now()->modify('-10 seconds')],
                lastSuccess: $this->clock->now()->modify('-150 seconds'),
            ),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now()->modify('-10 seconds'))],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_forwarded_failure_from_before_a_lapsed_entry_lock_still_counts(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(
                accountLockedAt: $this->clock->now()->modify('-78 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-116 seconds'),
                    $this->clock->now()->modify('-78 seconds'),
                ],
            ),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 30,
                maxFailure: 2,
            )),
            new UserPasswordState(failureTimes: [
                $this->clock->now()->modify('-118 seconds'),
                $this->clock->now()->modify('-26 seconds'),
            ]),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now()->modify('-26 seconds'))],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_forward_does_not_count_the_entry_failures_of_a_lapsed_lock(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(
                accountLockedAt: $this->clock->now()->modify('-92 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-92 seconds'),
                ],
            ),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 20,
                maxFailure: 2,
            )),
            new UserPasswordState(failureTimes: [
                $this->clock->now()->modify('-19 seconds'),
            ]),
        );

        self::assertSame(
            [],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_merged_failures_are_the_entrys_and_the_replicas_since_the_latest_success(): void
    {
        self::assertEquals(
            [
                $this->clock->now()->modify('-20 seconds'),
                $this->clock->now()->modify('-10 seconds'),
            ],
            $this->subject->mergedFailures(
                new UserPasswordState(failureTimes: [
                    $this->clock->now()->modify('-40 seconds'),
                    $this->clock->now()->modify('-20 seconds'),
                ]),
                new PasswordPolicy(lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 5,
                )),
                new UserPasswordState(
                    failureTimes: [
                        $this->clock->now()->modify('-10 seconds'),
                    ],
                    lastSuccess: $this->clock->now()->modify('-30 seconds'),
                ),
            ),
        );
    }

    public function test_merged_failures_drop_those_before_the_entrys_later_success(): void
    {
        self::assertEquals(
            [
                $this->clock->now()->modify('-20 seconds'),
                $this->clock->now()->modify('-10 seconds'),
            ],
            $this->subject->mergedFailures(
                new UserPasswordState(
                    failureTimes: [
                        $this->clock->now()->modify('-40 seconds'),
                        $this->clock->now()->modify('-28 seconds'),
                        $this->clock->now()->modify('-20 seconds'),
                    ],
                    lastSuccess: $this->clock->now()->modify('-25 seconds'),
                ),
                new PasswordPolicy(lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 5,
                )),
                new UserPasswordState(
                    failureTimes: [
                        $this->clock->now()->modify('-10 seconds'),
                    ],
                    lastSuccess: $this->clock->now()->modify('-30 seconds'),
                ),
            ),
        );
    }

    public function test_a_forward_without_a_success_keeps_a_lock_older_than_the_entry_success(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(
                accountLockedAt: $this->clock->now()->modify('-30 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-50 seconds'),
                    $this->clock->now()->modify('-40 seconds'),
                    $this->clock->now()->modify('-30 seconds'),
                ],
                lastSuccess: $this->clock->now()->modify('-10 seconds'),
            ),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 3,
            )),
            new UserPasswordState(),
        );

        self::assertArrayNotHasKey(
            'pwdAccountLockedTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_a_forwarded_success_and_the_failures_after_it_restamp_the_lock(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(
                accountLockedAt: $this->clock->now()->modify('-120 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-140 seconds'),
                    $this->clock->now()->modify('-130 seconds'),
                    $this->clock->now()->modify('-120 seconds'),
                ],
            ),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 600,
                maxFailure: 3,
            )),
            new UserPasswordState(
                failureTimes: [
                    $this->clock->now()->modify('-80 seconds'),
                    $this->clock->now()->modify('-70 seconds'),
                    $this->clock->now()->modify('-60 seconds'),
                ],
                lastSuccess: $this->clock->now()->modify('-90 seconds'),
            ),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now()->modify('-60 seconds'))],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_forwarded_lock_takes_the_tripping_failure_the_record_limit_trims_away(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(failureTimes: [
                $this->clock->now()->modify('-4 seconds'),
                $this->clock->now()->modify('-3 seconds'),
            ]),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 3,
                maxRecordedFailure: 3,
            )),
            new UserPasswordState(failureTimes: [
                $this->clock->now()->modify('-2 seconds'),
                $this->clock->now()->modify('-1 second'),
            ]),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now()->modify('-2 seconds'))],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_forward_without_a_success_keeps_a_lock_after_the_failure_threshold_is_raised(): void
    {
        $changes = $this->subject->recordForwardedState(
            $this->lockedOnThreeFailuresSinceYesterday(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 5,
            )),
            new UserPasswordState(failureTimes: [$this->clock->now()]),
        );

        self::assertArrayNotHasKey(
            'pwdAccountLockedTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_a_forward_without_a_success_keeps_a_lock_after_lockout_is_turned_off(): void
    {
        $changes = $this->subject->recordForwardedState(
            $this->lockedOnThreeFailuresSinceYesterday(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: false,
                maxFailure: 3,
            )),
            new UserPasswordState(failureTimes: [$this->clock->now()]),
        );

        self::assertArrayNotHasKey(
            'pwdAccountLockedTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_a_forward_adds_the_grace_logins_the_entry_lacks(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(graceUseTimes: [$this->minutesAgo(3)]),
            new PasswordPolicy(expiration: new PasswordExpirationRules(graceAuthnLimit: 3)),
            new UserPasswordState(graceUseTimes: [
                $this->minutesAgo(3),
                $this->minutesAgo(1),
            ]),
        );

        self::assertSame(
            [
                GeneralizedTime::formatWithFraction($this->minutesAgo(3)),
                GeneralizedTime::formatWithFraction($this->minutesAgo(1)),
            ],
            $this->changesByAttribute($changes)['pwdGraceUseTime'],
        );
    }

    public function test_a_forward_adds_the_oldest_grace_logins_up_to_the_grace_limit(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(),
            new PasswordPolicy(expiration: new PasswordExpirationRules(graceAuthnLimit: 2)),
            new UserPasswordState(graceUseTimes: [
                $this->minutesAgo(1),
                $this->minutesAgo(3),
                $this->minutesAgo(2),
            ]),
        );

        self::assertSame(
            [
                GeneralizedTime::formatWithFraction($this->minutesAgo(3)),
                GeneralizedTime::formatWithFraction($this->minutesAgo(2)),
            ],
            $this->changesByAttribute($changes)['pwdGraceUseTime'],
        );
    }

    public function test_a_forward_adds_no_grace_logins_once_the_grace_limit_is_reached(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(graceUseTimes: [$this->minutesAgo(3)]),
            new PasswordPolicy(expiration: new PasswordExpirationRules(graceAuthnLimit: 1)),
            new UserPasswordState(graceUseTimes: [$this->minutesAgo(1)]),
        );

        self::assertArrayNotHasKey(
            'pwdGraceUseTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_a_forward_adds_no_grace_logins_when_the_policy_allows_none(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(),
            new PasswordPolicy(),
            new UserPasswordState(graceUseTimes: [$this->minutesAgo(1)]),
        );

        self::assertArrayNotHasKey(
            'pwdGraceUseTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_a_forward_of_grace_logins_the_entry_holds_changes_none(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(graceUseTimes: [$this->minutesAgo(1)]),
            new PasswordPolicy(expiration: new PasswordExpirationRules(graceAuthnLimit: 3)),
            new UserPasswordState(graceUseTimes: [$this->minutesAgo(1)]),
        );

        self::assertArrayNotHasKey(
            'pwdGraceUseTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_a_permanent_lock_is_never_cleared_by_a_forward(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(
                accountLockedAt: $this->clock->now(),
                permanentlyLocked: true,
                failureTimes: [$this->clock->now()],
            ),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 2,
            )),
            new UserPasswordState(lastSuccess: $this->clock->now()),
        );

        self::assertTrue($changes->isEmpty());
    }

    public function test_a_forward_observed_under_a_replaced_password_is_dropped_with_its_success(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(
                changedAt: $this->clock->now(),
                failureTimes: [$this->clock->now()->modify('-2 minutes')],
            ),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 1,
            )),
            new UserPasswordState(
                changedAt: $this->clock->now()->modify('-1 day'),
                failureTimes: [$this->clock->now()->modify('-1 minute')],
                lastSuccess: $this->clock->now(),
            ),
        );

        self::assertTrue($changes->isEmpty());
    }

    public function test_a_forward_observed_under_the_current_password_is_applied(): void
    {
        $version = $this->clock->now()->modify('-1 day');
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(changedAt: $version),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 1,
            )),
            new UserPasswordState(
                changedAt: $version,
                failureTimes: [$this->clock->now()->modify('-1 minute')],
            ),
        );

        $byAttribute = $this->changesByAttribute($changes);

        self::assertArrayHasKey(
            'pwdAccountLockedTime',
            $byAttribute,
        );
        self::assertNotSame(
            [],
            $byAttribute['pwdAccountLockedTime'],
        );
    }

    public function test_a_forward_without_a_password_version_is_dropped_once_the_entry_has_one(): void
    {
        $changes = $this->subject->recordForwardedState(
            new UserPasswordState(changedAt: $this->clock->now()),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 1,
            )),
            new UserPasswordState(failureTimes: [$this->clock->now()->modify('-1 minute')]),
        );

        self::assertTrue($changes->isEmpty());
    }

    /**
     * @return list<DateTimeImmutable>
     */
    private function failuresMinutesAgo(int $count): array
    {
        $times = [];

        for ($minutes = $count; $minutes > 0; $minutes--) {
            $times[] = $this->minutesAgo($minutes);
        }

        return $times;
    }

    private function changeAttempt(
        ?UserPasswordState $state = null,
        ?PasswordPolicy $policy = null,
        ?string $oldPassword = null,
        bool $isSelf = true,
    ): PasswordChangeAttempt {
        return new PasswordChangeAttempt(
            newPassword: 'newpw',
            oldPassword: $oldPassword,
            state: $state ?? new UserPasswordState(),
            policy: $policy ?? new PasswordPolicy(),
            isSelf: $isSelf,
        );
    }

    private function engineWith(PasswordChangeConstraint $constraint): PasswordPolicyEngine
    {
        return new PasswordPolicyEngine(
            clock: $this->clock,
            changeConstraints: new PasswordChangeConstraintChain([$constraint]),
            uniqueTimes: $this->uniqueTimes,
            lockout: $this->lockout,
        );
    }

    private function minutesAgo(int $minutes): DateTimeImmutable
    {
        return $this->clock
            ->now()
            ->sub(new DateInterval(sprintf('PT%dM', $minutes)));
    }

    private function lockedOnThreeFailuresSinceYesterday(): UserPasswordState
    {
        return new UserPasswordState(
            accountLockedAt: $this->clock->now()->modify('-30 seconds'),
            failureTimes: [
                $this->clock->now()->modify('-50 seconds'),
                $this->clock->now()->modify('-40 seconds'),
                $this->clock->now()->modify('-30 seconds'),
            ],
            lastSuccess: $this->clock->now()->modify('-1 day'),
        );
    }

    private function lockedOnThreeFailuresLongAgo(): UserPasswordState
    {
        return new UserPasswordState(
            accountLockedAt: $this->clock->now()->modify('-400 seconds'),
            failureTimes: [
                $this->clock->now()->modify('-420 seconds'),
                $this->clock->now()->modify('-410 seconds'),
                $this->clock->now()->modify('-400 seconds'),
            ],
        );
    }

    /**
     * @param list<Change> $changes
     */
    private function findChange(
        array $changes,
        string $name,
    ): Change {
        $found = $this->findChangeOrNull(
            $changes,
            $name,
        );
        self::assertNotNull(
            $found,
            sprintf('Expected change for "%s" in operational changes.', $name),
        );

        return $found;
    }

    /**
     * @param list<Change> $changes
     */
    private function findChangeOrNull(
        array $changes,
        string $name,
    ): ?Change {
        foreach ($changes as $change) {
            if (strcasecmp($change->getAttribute()->getName(), $name) === 0) {
                return $change;
            }
        }

        return null;
    }

    private function historyEntry(
        DateTimeImmutable $when,
        string $stored,
    ): HistoryEntry {
        return HistoryEntry::forStoredPassword(
            $when->setTimezone(new DateTimeZone('UTC')),
            $stored,
        );
    }

    /**
     * @return array<string, string[]>
     */
    private function changesByAttribute(OperationalChanges $changes): array
    {
        $byAttribute = [];

        foreach ($changes->changes as $change) {
            $byAttribute[$change->getAttribute()->getName()] = $change->getAttribute()->getValues();
        }

        return $byAttribute;
    }

    private function stubConstraint(?PasswordPolicyOutcome $outcome): PasswordChangeConstraint
    {
        $stub = $this->createMock(PasswordChangeConstraint::class);
        $stub
            ->method('check')
            ->willReturn($outcome);

        return $stub;
    }
}
