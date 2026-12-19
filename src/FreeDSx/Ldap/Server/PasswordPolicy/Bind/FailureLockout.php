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
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;

/**
 * The lockout rules a local bind and a replica's forwarded state are both judged by, as of the current time.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class FailureLockout
{
    /**
     * Failure timestamps kept when a policy names no limit, enough for the delay to keep doubling to any sane
     * pwdMaxDelay.
     */
    private const DEFAULT_MAX_RECORDED_FAILURE = 16;

    public function __construct(private ClockInterface $clock) {}

    /**
     * Whether the account is currently locked: permanently, or within an unexpired pwdLockoutDuration window.
     */
    public function isLockoutEffective(
        UserPasswordState $state,
        PasswordPolicy $policy,
    ): bool {
        if ($state->lockout->permanentlyLocked) {
            return true;
        }

        return $state->lockout->lockedAt !== null
            && $policy->lockout->isLockInForce(
                $state->lockout->lockedAt,
                $this->clock->now(),
            );
    }

    /**
     * A timed lock whose pwdLockoutDuration has elapsed (such a lock must be cleared so failure counting restarts).
     */
    public function hasExpiredLock(
        UserPasswordState $state,
        PasswordPolicy $policy,
    ): bool {
        return $state->lockout->lockedAt !== null
            && !$state->lockout->permanentlyLocked
            && !$this->isLockoutEffective(
                $state,
                $policy,
            );
    }

    /**
     * @param list<DateTimeImmutable> $failures
     * @return list<DateTimeImmutable>
     */
    public function trimFailuresToInterval(
        array $failures,
        PasswordPolicy $policy,
    ): array {
        $now = $this->clock->now();

        return array_values(array_filter(
            $failures,
            fn(DateTimeImmutable $t): bool => $this->isWithinFailureCountInterval(
                $t,
                $now,
                $policy,
            ),
        ));
    }

    /**
     * Whether pwdFailureCountInterval still counts a failure at one instant from another, always true without one.
     */
    public function isWithinFailureCountInterval(
        DateTimeImmutable $instant,
        DateTimeImmutable $at,
        PasswordPolicy $policy,
    ): bool {
        $interval = $policy->lockout->failureCountInterval;

        if ($interval === null || $interval === 0) {
            return true;
        }

        return ($at->getTimestamp() - $instant->getTimestamp()) < $interval;
    }

    /**
     * The newest timestamps only.
     *
     * @param list<DateTimeImmutable> $failures
     * @return list<DateTimeImmutable>
     */
    public function trimFailuresToRecordLimit(
        array $failures,
        PasswordPolicy $policy,
    ): array {
        // Never below the lockout threshold, which is counted from what is kept.
        $limit = max(
            $policy->lockout->maxRecordedFailure ?: self::DEFAULT_MAX_RECORDED_FAILURE,
            $policy->lockout->maxFailure ?? 0,
        );

        if (count($failures) <= $limit) {
            return $failures;
        }
        usort(
            $failures,
            static fn(DateTimeImmutable $a, DateTimeImmutable $b): int => $a <=> $b,
        );

        return array_slice(
            $failures,
            -$limit,
        );
    }
}
