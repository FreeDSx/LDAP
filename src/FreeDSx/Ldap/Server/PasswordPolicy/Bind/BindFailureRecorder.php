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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Bind;

use DateTimeImmutable;
use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Clock\ClockInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\OperationalChanges;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordPolicyOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\RecordedOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\UniquePolicyTimeFactory;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;

/**
 * Records a failed bind against the account and decides whether it locks and how long the response is delayed.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class BindFailureRecorder
{
    public function __construct(
        private ClockInterface $clock,
        private FailureLockout $lockout,
        private UniquePolicyTimeFactory $uniqueTimes,
    ) {}

    /**
     * Record a failed bind: append the current time to pwdFailureTime, and trip the lockout if the retained failure count meets pwdMaxFailure.
     *
     * Note: pwdFailureTime accumulates regardless of pwdLockout. Only the lock transition requires pwdLockout=TRUE (draft-behera-10 §5.2.9, §5.3.2).
     */
    public function record(
        UserPasswordState $state,
        PasswordPolicy $policy,
    ): RecordedOutcome {
        $expired = $this->lockout->hasExpiredLock(
            $state,
            $policy,
        );
        $priorFailures = $expired ? [] : $state->failureTimes;

        $retained = $this->lockout->trimFailuresToInterval(
            $priorFailures,
            $policy,
        );
        $failedAt = $this->uniqueTimes->next($retained);
        $retained[] = $failedAt;
        $retained = $this->lockout->trimFailuresToRecordLimit(
            $retained,
            $policy,
        );

        $changes = [Change::replace(
            PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
            ...array_map(
                GeneralizedTime::formatWithFraction(...),
                $retained,
            ),
        )];

        $outcome = PasswordPolicyOutcome::allow();

        if ($this->shouldTripLockout($state, $policy, $retained)) {
            $changes[] = Change::replace(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                GeneralizedTime::formatWithFraction($this->lockTime($failedAt)),
            );
            $outcome = PasswordPolicyOutcome::refused(PwdPolicyError::ACCOUNT_LOCKED);
        } elseif ($expired) {
            $changes[] = Change::reset(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME);
        }

        return new RecordedOutcome(
            $outcome,
            OperationalChanges::of(...$changes),
            $this->bindFailureDelay(
                $policy,
                count($retained),
            ),
        );
    }

    /**
     * The delay a first failure earns, for a bind name that resolves to no entry and so has no failure count.
     */
    public function initialDelay(PasswordPolicy $policy): float
    {
        return $this->bindFailureDelay(
            $policy,
            1,
        );
    }

    /**
     * The tripping failure's time, or now when a clock stepped back stamped that failure in a later second.
     */
    private function lockTime(DateTimeImmutable $failedAt): DateTimeImmutable
    {
        $now = $this->clock->now();

        return $failedAt->getTimestamp() > $now->getTimestamp()
            ? $now
            : $failedAt;
    }

    /**
     * @param list<DateTimeImmutable> $retained
     */
    private function shouldTripLockout(
        UserPasswordState $state,
        PasswordPolicy $policy,
        array $retained,
    ): bool {
        return match (true) {
            $policy->lockout->enabled !== true,
            $policy->lockout->maxFailure === null,
            $policy->lockout->maxFailure === 0,
            $this->lockout->isLockoutEffective(
                $state,
                $policy,
            ) => false,
            default => count($retained) >= $policy->lockout->maxFailure,
        };
    }

    /**
     * Response delay after a failed bind (draft-behera-10 §5.2.11-5.2.12), starting at pwdMinDelay and doubling per
     * consecutive failure up to pwdMaxDelay, or none unless both delays are positive.
     */
    private function bindFailureDelay(
        PasswordPolicy $policy,
        int $failureCount,
    ): float {
        $minDelay = $policy->lockout->minDelay ?? 0;
        $maxDelay = $policy->lockout->maxDelay ?? 0;

        if ($minDelay <= 0 || $maxDelay <= 0 || $failureCount < 1) {
            return 0.0;
        }

        // Cap the exponent so the doubling cannot overflow before the maxDelay clamp applies.
        $doublings = min(
            $failureCount - 1,
            30,
        );

        return (float) min(
            $minDelay * (2 ** $doublings),
            $maxDelay,
        );
    }
}
