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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Replica;

use DateTimeImmutable;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\FailureLockout;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\LastSuccessPrecision;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\OperationalChanges;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ExpirationState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\PolicyInstants;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;

/**
 * Merges the password state a replica observed into the entry, as one server seeing the same binds would hold it.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ForwardedStateMerger
{
    public function __construct(
        private ClockInterface $clock,
        private FailureLockout $lockout,
        private LastSuccessPrecision $precision,
    ) {}

    /**
     * Merge a replica's forwarded state into the entry, deciding its lock as one server seeing the same binds would.
     *
     * @param UserPasswordState $forwarded What the replica observed, under the password its pwdChangedTime names.
     */
    public function merge(
        UserPasswordState $state,
        PasswordPolicy $policy,
        UserPasswordState $forwarded,
    ): OperationalChanges {
        if ($state->lockout->permanentlyLocked) {
            return OperationalChanges::none();
        }

        // State observed under a password since replaced says nothing about the current one, its success included.
        if (!ExpirationState::isSameVersion($forwarded->expiration->changedAt, $state->expiration->changedAt)) {
            return OperationalChanges::none();
        }

        $lastSuccess = $forwarded->expiration->lastSuccess;
        $counted = $this->mergedFailures(
            $state,
            $policy,
            $forwarded,
        );

        $changes = $this->appendForwardedLockChange(
            $this->failureTimeChanges(
                $state,
                $counted,
                $policy,
            ),
            $state,
            $policy,
            $this->trippingFailure(
                $policy,
                $counted,
            ),
            $lastSuccess,
        );
        $changes = $this->appendForwardedGraceUses(
            $changes,
            $state,
            $policy,
            $forwarded->expiration->graceUseTimes,
        );

        return OperationalChanges::of(...$this->appendForwardedLastSuccess(
            $changes,
            $state,
            $policy,
            $lastSuccess,
        ));
    }

    /**
     * The failures one server would count once the entry takes in what a replica observed under the same password.
     *
     * @return list<DateTimeImmutable>
     */
    public function mergedFailures(
        UserPasswordState $state,
        PasswordPolicy $policy,
        UserPasswordState $observed,
    ): array {
        return $this->countedFailures(
            $policy,
            $this->afterSuccess(
                PolicyInstants::union(
                    $this->priorFailures(
                        $state,
                        $policy,
                        $observed->expiration->lastSuccess,
                    ),
                    $observed->lockout->failureTimes,
                ),
                $this->latestOf(
                    $state->expiration->lastSuccess,
                    $observed->expiration->lastSuccess,
                    $state->lockout->unlockedAt,
                ),
            ),
        );
    }

    /**
     * Drop failures a successful bind or an unlock at the given instant supersedes, including one at that very instant.
     *
     * @param list<DateTimeImmutable> $failures
     * @return list<DateTimeImmutable>
     */
    private function afterSuccess(
        array $failures,
        ?DateTimeImmutable $success,
    ): array {
        if ($success === null) {
            return $failures;
        }

        return array_values(array_filter(
            $failures,
            static fn(DateTimeImmutable $t): bool => $t > $success,
        ));
    }

    /**
     * The failures the entry keeps, counted within pwdFailureCountInterval and the record limit, when they differ.
     *
     * @param list<DateTimeImmutable> $counted
     * @return list<Change>
     */
    private function failureTimeChanges(
        UserPasswordState $state,
        array $counted,
        PasswordPolicy $policy,
    ): array {
        $kept = $this->lockout->trimFailuresToRecordLimit(
            $this->lockout->trimFailuresToInterval(
                $counted,
                $policy,
            ),
            $policy,
        );

        if (self::isSameTimes($kept, $state->lockout->failureTimes)) {
            return [];
        }

        return [Change::replace(
            PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
            ...array_map(
                GeneralizedTime::formatWithFraction(...),
                $kept,
            ),
        )];
    }

    /**
     * @param list<DateTimeImmutable> $times
     * @param list<DateTimeImmutable> $others
     */
    private static function isSameTimes(
        array $times,
        array $others,
    ): bool {
        $extra = PolicyInstants::without(
            $times,
            $others,
        );
        $missing = PolicyInstants::without(
            $others,
            $times,
        );

        return $extra === []
            && $missing === [];
    }

    /**
     * Keep a lock no forwarded success undoes, otherwise lock at the failure that trips one or clear the lock.
     *
     * @param list<Change> $changes
     * @return list<Change>
     */
    private function appendForwardedLockChange(
        array $changes,
        UserPasswordState $state,
        PasswordPolicy $policy,
        ?DateTimeImmutable $trippedAt,
        ?DateTimeImmutable $forwardedSuccess,
    ): array {
        $locked = $this->lockout->isLockoutEffective(
            $state,
            $policy,
        );
        if ($locked && !$this->successEndsLock($state, $policy, $forwardedSuccess)) {
            return $changes;
        }

        if ($trippedAt !== null) {
            // A lock takes the time of the failure that trips it, wherever that failure was observed.
            $changes[] = Change::replace(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                GeneralizedTime::formatWithFraction($trippedAt),
            );
        } elseif ($state->lockout->lockedAt !== null) {
            $changes[] = Change::reset(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME);
        }

        return $changes;
    }

    /**
     * Take the replica's last successful bind when it is newer than the entry's, unless it alone would be written and
     * the entry's is recent enough to stand for it.
     *
     * @param list<Change> $changes
     * @return list<Change>
     */
    private function appendForwardedLastSuccess(
        array $changes,
        UserPasswordState $state,
        PasswordPolicy $policy,
        ?DateTimeImmutable $lastSuccess,
    ): array {
        $stored = $state->expiration->lastSuccess;
        if ($lastSuccess === null || ($stored !== null && $lastSuccess <= $stored)) {
            return $changes;
        }
        if ($changes === [] && $this->precision->covers($stored, $lastSuccess, $policy)) {
            return $changes;
        }

        $changes[] = Change::replace(
            PasswordPolicyOid::NAME_PWD_LAST_SUCCESS,
            GeneralizedTime::formatWithFraction($lastSuccess),
        );

        return $changes;
    }

    /**
     * @param list<Change> $changes
     * @param list<DateTimeImmutable> $forwarded
     * @return list<Change>
     */
    private function appendForwardedGraceUses(
        array $changes,
        UserPasswordState $state,
        PasswordPolicy $policy,
        array $forwarded,
    ): array {
        $room = ($policy->expiration->graceAuthnLimit ?? 0) - count($state->expiration->graceUseTimes);
        $added = $this->missingGraceUses(
            $state,
            $forwarded,
        );

        if ($room <= 0 || $added === []) {
            return $changes;
        }

        $changes[] = Change::replace(
            PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
            ...array_map(
                GeneralizedTime::formatWithFraction(...),
                [
                    ...$state->expiration->graceUseTimes,
                    ...array_slice(
                        $added,
                        0,
                        $room,
                    ),
                ],
            ),
        );

        return $changes;
    }

    /**
     * The forwarded grace logins the entry does not hold, oldest first.
     *
     * @param list<DateTimeImmutable> $forwarded
     * @return list<DateTimeImmutable>
     */
    private function missingGraceUses(
        UserPasswordState $state,
        array $forwarded,
    ): array {
        $added = array_slice(
            PolicyInstants::union(
                $state->expiration->graceUseTimes,
                $forwarded,
            ),
            count($state->expiration->graceUseTimes),
        );
        usort(
            $added,
            static fn(DateTimeImmutable $a, DateTimeImmutable $b): int => $a <=> $b,
        );

        return $added;
    }

    /**
     * A success ends a lock it met or followed, or one whose failures it splits within pwdFailureCountInterval.
     */
    private function successEndsLock(
        UserPasswordState $state,
        PasswordPolicy $policy,
        ?DateTimeImmutable $success,
    ): bool {
        if ($success === null || !$this->successUndoesLock($state, $success)) {
            return false;
        }

        // Failures after a success within the count interval cannot have aged out; the success alone left them short.
        return $success >= $state->lockout->lockedAt
            || $this->lockout->isWithinFailureCountInterval(
                $success,
                $this->clock->now(),
                $policy,
            );
    }

    /**
     * A success undoes a lock it met or followed, or one whose run it splits by superseding a failure the entry holds.
     */
    private function successUndoesLock(
        UserPasswordState $state,
        DateTimeImmutable $success,
    ): bool {
        $lockedAt = $state->lockout->lockedAt;
        if ($lockedAt === null) {
            return false;
        }
        if ($success >= $lockedAt) {
            return true;
        }

        return count($this->afterSuccess(
            $state->lockout->failureTimes,
            $success,
        )) !== count($state->lockout->failureTimes);
    }

    /**
     * The entry's failures still counted, none once its lock has lapsed unless a forwarded success undid that lock.
     *
     * @return list<DateTimeImmutable>
     */
    private function priorFailures(
        UserPasswordState $state,
        PasswordPolicy $policy,
        ?DateTimeImmutable $forwardedSuccess,
    ): array {
        if (!$this->lockout->hasExpiredLock($state, $policy)) {
            return $state->lockout->failureTimes;
        }
        if ($forwardedSuccess !== null && $this->successUndoesLock($state, $forwardedSuccess)) {
            return $state->lockout->failureTimes;
        }

        return [];
    }

    /**
     * The failures one server would count, judging the interval at each and restarting once a lock they trip lapses.
     *
     * @param list<DateTimeImmutable> $failures
     * @return list<DateTimeImmutable>
     */
    private function countedFailures(
        PasswordPolicy $policy,
        array $failures,
    ): array {
        [$counted, $lockedAt] = $this->walkFailures(
            $policy,
            $failures,
        );

        // Nothing counts toward a lock that has lapsed by now.
        if ($lockedAt !== null && !$policy->lockout->isLockInForce($lockedAt, $this->clock->now())) {
            return [];
        }

        return $counted;
    }

    /**
     * Walk the failures oldest first as one server would, returning those still counted and the failure that locked.
     *
     * @param list<DateTimeImmutable> $failures
     * @return array{list<DateTimeImmutable>, ?DateTimeImmutable}
     */
    private function walkFailures(
        PasswordPolicy $policy,
        array $failures,
    ): array {
        $maxFailure = self::lockoutThreshold($policy);
        $counted = [];
        $first = 0;
        $lockedAt = null;

        usort(
            $failures,
            static fn(DateTimeImmutable $a, DateTimeImmutable $b): int => $a <=> $b,
        );
        foreach ($failures as $failure) {
            // A failure after a lock lapses starts the count again, as one server would.
            if ($lockedAt !== null && !$policy->lockout->isLockInForce($lockedAt, $failure)) {
                $first = count($counted);
                $lockedAt = null;
            }
            if ($lockedAt === null) {
                $first = $this->firstWithinInterval(
                    $counted,
                    $first,
                    $failure,
                    $policy,
                );
            }
            $counted[] = $failure;

            if ($lockedAt === null && count($counted) - $first === $maxFailure) {
                $lockedAt = $failure;
            }
        }

        return [
            array_slice(
                $counted,
                $first,
            ),
            $lockedAt,
        ];
    }

    /**
     * The first index from the given one whose failure is within pwdFailureCountInterval of an instant, oldest first.
     *
     * @param list<DateTimeImmutable> $run
     */
    private function firstWithinInterval(
        array $run,
        int $first,
        DateTimeImmutable $at,
        PasswordPolicy $policy,
    ): int {
        while ($first < count($run) && !$this->lockout->isWithinFailureCountInterval($run[$first], $at, $policy)) {
            $first++;
        }

        return $first;
    }

    /**
     * The retained failure that brought the count to pwdMaxFailure, or null when lockout is off or it falls short.
     *
     * @param list<DateTimeImmutable> $retained
     */
    private function trippingFailure(
        PasswordPolicy $policy,
        array $retained,
    ): ?DateTimeImmutable {
        $maxFailure = self::lockoutThreshold($policy);

        if ($maxFailure === null || count($retained) < $maxFailure) {
            return null;
        }
        usort(
            $retained,
            static fn(DateTimeImmutable $a, DateTimeImmutable $b): int => $a <=> $b,
        );

        return $retained[$maxFailure - 1];
    }

    /**
     * The pwdMaxFailure count that trips a lock, or null when the policy locks no account on failures.
     *
     * @return positive-int|null
     */
    private static function lockoutThreshold(PasswordPolicy $policy): ?int
    {
        if (!$policy->lockout->locksOut()) {
            return null;
        }

        return $policy->lockout->maxFailure;
    }

    private function latestOf(?DateTimeImmutable ...$instants): ?DateTimeImmutable
    {
        $known = array_filter($instants);

        return $known === []
            ? null
            : max($known);
    }
}
