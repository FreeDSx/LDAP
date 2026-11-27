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

namespace FreeDSx\Ldap\Server\PasswordPolicy;

use DateTimeImmutable;
use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Clock\ClockInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeConstraintChain;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\OperationalChanges;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordPolicyOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\RecordedOutcome;

/**
 * Core decision / tracking engine for draft-behera-10 password policy.
 */
final readonly class PasswordPolicyEngine
{
    /**
     * Failure timestamps kept when a policy names no limit.
     *
     * Enough for the delay to keep doubling to any sane pwdMaxDelay.
     */
    private const DEFAULT_MAX_RECORDED_FAILURE = 16;

    /**
     * The diagnostic for a refused account, identical to a wrong password's.
     */
    private const REFUSED = 'Invalid credentials.';

    private UniquePolicyTimeFactory $uniqueTimes;

    public function __construct(
        private ClockInterface $clock,
        private PasswordChangeConstraintChain $changeConstraints,
        ?UniquePolicyTimeFactory $uniqueTimes = null,
    ) {
        // The Container injects the configured factory; the fallback reuses this engine's clock so tests stay in sync.
        $this->uniqueTimes = $uniqueTimes
            ?? UniquePolicyTimeFactory::afterNewest($this->clock);
    }

    /**
     * Lockout check applied before the inner authenticator verifies credentials.
     */
    public function evaluatePreBind(
        UserPasswordState $state,
        PasswordPolicy $policy,
    ): PasswordPolicyOutcome {
        return $this->evaluateValidityWindow($state)
            ?? $this->evaluateIdleLockout($state, $policy)
            ?? ($this->isLockoutEffective($state, $policy)
                ? self::denyLocked()
                : PasswordPolicyOutcome::allow());
    }

    /**
     * Failure-driven lockout check only, for replica-local state that carries no primary-owned validity/idle policy.
     */
    public function evaluateLocalLockout(
        UserPasswordState $state,
        PasswordPolicy $policy,
    ): PasswordPolicyOutcome {
        return $this->isLockoutEffective($state, $policy)
            ? self::denyLocked()
            : PasswordPolicyOutcome::allow();
    }

    /**
     * Record a failed bind: append the current time to pwdFailureTime, and trip the lockout if the retained failure count meets pwdMaxFailure.
     *
     * Note: pwdFailureTime accumulates regardless of pwdLockout. Only the lock transition requires pwdLockout=TRUE (draft-behera-10 §5.2.9, §5.3.2).
     */
    public function recordBindFailure(
        UserPasswordState $state,
        PasswordPolicy $policy,
    ): RecordedOutcome {
        $expired = $this->hasExpiredLock($state, $policy);
        $priorFailures = $expired ? [] : $state->failureTimes;

        $retained = $this->trimFailuresToInterval(
            $priorFailures,
            $policy,
        );
        $failedAt = $this->uniqueTimes->next($retained);
        $retained[] = $failedAt;
        $retained = $this->trimFailuresToRecordLimit(
            $retained,
            $policy,
        );

        $changes = [Change::replace(
            PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
            ...self::formatTimes($retained),
        )];

        $outcome = PasswordPolicyOutcome::allow();

        if ($this->shouldTripLockout($state, $policy, $retained)) {
            $changes[] = Change::replace(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                GeneralizedTime::formatWithFraction($this->lockTime($failedAt)),
            );
            $outcome = self::denyLocked();
        } elseif ($expired) {
            $changes[] = Change::reset(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME);
        }

        return new RecordedOutcome(
            $outcome,
            OperationalChanges::of(...$changes),
            $this->bindFailureDelay($policy, count($retained)),
        );
    }

    /**
     * May deny if the password is expired and no grace remains; otherwise clears failures / lockout and surfaces any
     * warning (expiration, grace, reset).
     */
    public function recordBindSuccess(
        UserPasswordState $state,
        PasswordPolicy $policy,
    ): RecordedOutcome {
        $now = $this->clock->now();
        $secondsRemaining = $this->secondsUntilExpiration(
            $state,
            $policy,
        );
        $isExpired = $secondsRemaining !== null && $secondsRemaining <= 0;

        if ($isExpired && !$this->graceAvailable($state, $policy, $secondsRemaining)) {
            return new RecordedOutcome(
                PasswordPolicyOutcome::deny(
                    PwdPolicyError::PASSWORD_EXPIRED,
                    ResultCode::INVALID_CREDENTIALS,
                    'Password has expired.',
                ),
                OperationalChanges::none(),
            );
        }

        $changes = $this->buildSuccessChanges(
            $state,
            $now,
            $isExpired,
        );
        $outcome = $this->composeSuccessOutcome(
            $state,
            $policy,
            $secondsRemaining,
            $isExpired,
        );

        return new RecordedOutcome(
            $outcome,
            OperationalChanges::of(...$changes),
        );
    }

    /**
     * Merge a replica's forwarded state into the entry, deciding its lock as one server seeing the same binds would.
     *
     * @param UserPasswordState $forwarded What the replica observed, under the password its pwdChangedTime names.
     */
    public function recordForwardedState(
        UserPasswordState $state,
        PasswordPolicy $policy,
        UserPasswordState $forwarded,
    ): OperationalChanges {
        if ($state->permanentlyLocked) {
            return OperationalChanges::none();
        }

        // State observed under a password since replaced says nothing about the current one, its success included.
        if (!UserPasswordState::isSameVersion($forwarded->changedAt, $state->changedAt)) {
            return OperationalChanges::none();
        }

        $lastSuccess = $forwarded->lastSuccess;
        $counted = $this->countedFailures(
            $policy,
            $this->afterSuccess(
                UserPasswordState::unionTimes(
                    $this->priorFailures(
                        $state,
                        $policy,
                        $lastSuccess,
                    ),
                    $forwarded->failureTimes,
                ),
                $this->latestOf(
                    $state->lastSuccess,
                    $lastSuccess,
                ),
            ),
        );

        $changes = [Change::replace(
            PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
            ...self::formatTimes($this->trimFailuresToRecordLimit(
                $this->trimFailuresToInterval(
                    $counted,
                    $policy,
                ),
                $policy,
            )),
        )];

        $changes = $this->appendForwardedLockChange(
            $changes,
            $state,
            $policy,
            $this->trippingFailure(
                $policy,
                $counted,
            ),
            $lastSuccess,
        );
        if ($lastSuccess !== null && ($state->lastSuccess === null || $lastSuccess > $state->lastSuccess)) {
            $changes[] = Change::replace(
                PasswordPolicyOid::NAME_PWD_LAST_SUCCESS,
                GeneralizedTime::formatWithFraction($lastSuccess),
            );
        }

        $changes = $this->appendForwardedGraceUses(
            $changes,
            $state,
            $policy,
            $forwarded->graceUseTimes,
        );

        return OperationalChanges::of(...$changes);
    }

    /**
     * Evaluate a password change against the configured constraint chain.
     */
    public function evaluatePasswordChange(PasswordChangeAttempt $attempt): PasswordPolicyOutcome
    {
        return $this->changeConstraints->evaluate($attempt)
            ?? PasswordPolicyOutcome::allow();
    }

    /**
     * Stamp pwdChangedTime, rotate pwdHistory, set/clear pwdReset, and clear pwdFailureTime / pwdAccountLockedTime /
     * pwdGraceUseTime.
     *
     * @param list<string> $replacedPasswords stored values the entry held before this change, empty when it held none
     */
    public function recordPasswordChange(
        array $replacedPasswords,
        UserPasswordState $state,
        PasswordPolicy $policy,
        bool $isSelf = true,
    ): OperationalChanges {
        $now = $this->clock->now();

        // Sub-second precision keeps two changes within one second apart for a replica comparing password versions.
        $changes = [Change::replace(
            PasswordPolicyOid::NAME_PWD_CHANGED_TIME,
            GeneralizedTime::formatWithFraction($now),
        )];

        $historyChange = $this->buildHistoryChange(
            $replacedPasswords,
            $state,
            $policy,
            $now,
        );
        if ($historyChange !== null) {
            $changes[] = $historyChange;
        }

        $resetChange = $this->buildResetChange(
            $state,
            $policy,
            $isSelf,
        );
        if ($resetChange !== null) {
            $changes[] = $resetChange;
        }
        if ($state->failureTimes !== []) {
            $changes[] = Change::reset(PasswordPolicyOid::NAME_PWD_FAILURE_TIME);
        }
        if ($state->isLocked()) {
            $changes[] = Change::reset(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME);
        }
        if ($state->graceUseTimes !== []) {
            $changes[] = Change::reset(PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME);
        }

        return OperationalChanges::of(...$changes);
    }

    /**
     * The delay a first failure earns, for a bind name that resolves to no entry and so has no failure count.
     */
    public function initialFailureDelay(PasswordPolicy $policy): float
    {
        return $this->bindFailureDelay(
            $policy,
            1,
        );
    }

    /**
     * Drop failures a successful bind at the given instant supersedes, including one at that very instant.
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
        if ($this->isLockoutEffective($state, $policy) && !$this->successEndsLock($state, $policy, $forwardedSuccess)) {
            return $changes;
        }

        if ($trippedAt !== null) {
            // A lock takes the time of the failure that trips it, wherever that failure was observed.
            $changes[] = Change::replace(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                GeneralizedTime::formatWithFraction($trippedAt),
            );
        } elseif ($state->accountLockedAt !== null) {
            $changes[] = Change::reset(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME);
        }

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
        $room = ($policy->expiration->graceAuthnLimit ?? 0) - count($state->graceUseTimes);
        $added = array_slice(
            UserPasswordState::unionTimes(
                $state->graceUseTimes,
                $forwarded,
            ),
            count($state->graceUseTimes),
        );

        if ($room <= 0 || $added === []) {
            return $changes;
        }
        usort(
            $added,
            static fn(DateTimeImmutable $a, DateTimeImmutable $b): int => $a <=> $b,
        );

        $changes[] = Change::replace(
            PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
            ...self::formatTimes([
                ...$state->graceUseTimes,
                ...array_slice(
                    $added,
                    0,
                    $room,
                ),
            ]),
        );

        return $changes;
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
        return $success >= $state->accountLockedAt
            || $this->isWithinFailureCountInterval(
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
        if ($state->accountLockedAt === null) {
            return false;
        }
        if ($success >= $state->accountLockedAt) {
            return true;
        }

        return count($this->afterSuccess(
            $state->failureTimes,
            $success,
        )) !== count($state->failureTimes);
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
        if (!$this->hasExpiredLock($state, $policy)) {
            return $state->failureTimes;
        }
        if ($forwardedSuccess !== null && $this->successUndoesLock($state, $forwardedSuccess)) {
            return $state->failureTimes;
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
            if ($lockedAt !== null && !$this->isLockInForce($lockedAt, $failure, $policy)) {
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

        // Nothing counts toward a lock that has lapsed by now.
        if ($lockedAt !== null && !$this->isLockInForce($lockedAt, $this->clock->now(), $policy)) {
            return [];
        }

        return array_slice(
            $counted,
            $first,
        );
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
        while ($first < count($run) && !$this->isWithinFailureCountInterval($run[$first], $at, $policy)) {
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
        $maxFailure = $policy->lockout->maxFailure;

        if ($policy->lockout->enabled !== true || $maxFailure === null || $maxFailure < 1) {
            return null;
        }

        return $maxFailure;
    }

    /**
     * Lock an account that has had no successful bind within pwdMaxIdle seconds (draft-behera-10 §5.2.19, §5.3.x).
     */
    private function evaluateIdleLockout(
        UserPasswordState $state,
        PasswordPolicy $policy,
    ): ?PasswordPolicyOutcome {
        $maxIdle = $policy->expiration->maxIdle;
        // draft-behera-11 §7.1 counts from the last successful bind, falling back to the change time only when
        // no bind has been recorded, so a password change does not itself refresh idleness.
        $since = $state->lastSuccess ?? $state->changedAt;
        if ($maxIdle === null || $maxIdle === 0 || $since === null) {
            return null;
        }

        $idleSeconds = $this->clock->now()->getTimestamp() - $since->getTimestamp();
        if ($idleSeconds < $maxIdle) {
            return null;
        }

        return PasswordPolicyOutcome::deny(
            PwdPolicyError::ACCOUNT_LOCKED,
            ResultCode::INVALID_CREDENTIALS,
            self::REFUSED,
        );
    }

    /**
     * Reject a bind outside the pwdStartTime / pwdEndTime validity window (draft-behera-10 §5.3.8-5.3.9).
     */
    private function evaluateValidityWindow(UserPasswordState $state): ?PasswordPolicyOutcome
    {
        $now = $this->clock->now();

        if ($state->startTime !== null && $now < $state->startTime) {
            return new PasswordPolicyOutcome(
                denied: true,
                ldapResultCode: ResultCode::INVALID_CREDENTIALS,
                diagnostic: self::REFUSED,
            );
        }
        // draft-behera-11 §7.1 locks at the instant pwdEndTime is reached, not the second after it.
        if ($state->endTime !== null && $now >= $state->endTime) {
            return PasswordPolicyOutcome::deny(
                PwdPolicyError::PASSWORD_EXPIRED,
                ResultCode::INVALID_CREDENTIALS,
                self::REFUSED,
            );
        }

        return null;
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
     * Whether the account is currently locked: permanently, or within an unexpired pwdLockoutDuration window.
     */
    private function isLockoutEffective(
        UserPasswordState $state,
        PasswordPolicy $policy,
    ): bool {
        if ($state->permanentlyLocked) {
            return true;
        }

        return $state->accountLockedAt !== null
            && $this->isLockInForce(
                $state->accountLockedAt,
                $this->clock->now(),
                $policy,
            );
    }

    /**
     * Whether a lock set at one instant is still in force at another, always true without a pwdLockoutDuration.
     */
    private function isLockInForce(
        DateTimeImmutable $lockedAt,
        DateTimeImmutable $at,
        PasswordPolicy $policy,
    ): bool {
        $duration = $policy->lockout->duration;

        if ($duration === null || $duration === 0) {
            return true;
        }

        return ($at->getTimestamp() - $lockedAt->getTimestamp()) < $duration;
    }

    /**
     * A timed lock whose pwdLockoutDuration has elapsed (such a lock must be cleared so failure counting restarts).
     */
    private function hasExpiredLock(
        UserPasswordState $state,
        PasswordPolicy $policy,
    ): bool {
        return $state->accountLockedAt !== null
            && !$state->permanentlyLocked
            && !$this->isLockoutEffective($state, $policy);
    }

    /**
     * @param list<DateTimeImmutable> $failures
     * @return list<DateTimeImmutable>
     */
    private function trimFailuresToInterval(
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
    private function isWithinFailureCountInterval(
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
    private function trimFailuresToRecordLimit(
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
            $this->isLockoutEffective($state, $policy) => false,
            default => count($retained) >= $policy->lockout->maxFailure,
        };
    }

    /**
     * Response delay after a failed bind (draft-behera-10 §5.2.11-5.2.12): starts at pwdMinDelay and doubles per
     * consecutive failure, capped at pwdMaxDelay. Disabled unless both delays are positive.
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
        $doublings = min($failureCount - 1, 30);

        return (float) min(
            $minDelay * (2 ** $doublings),
            $maxDelay,
        );
    }

    /**
     * Seconds remaining until pwdChangedTime + pwdMaxAge; null when expiration isn't configured or pwdChangedTime is
     * missing.
     *
     * Note: negative means already expired.
     */
    private function secondsUntilExpiration(
        UserPasswordState $state,
        PasswordPolicy $policy,
    ): ?int {
        $maxAge = $policy->expiration->maxAge;
        if ($maxAge === null || $maxAge === 0 || $state->changedAt === null) {
            return null;
        }

        $age = $this->clock->now()->getTimestamp()
            - $state->changedAt->getTimestamp();

        return $maxAge - $age;
    }

    /**
     * Number of grace logins still available. 0 means none left (or no grace configured).
     */
    private function graceRemaining(
        UserPasswordState $state,
        PasswordPolicy $policy,
    ): int {
        $limit = $policy->expiration->graceAuthnLimit;
        if ($limit === null || $limit === 0) {
            return 0;
        }

        return max(
            0,
            $limit - count($state->graceUseTimes),
        );
    }

    /**
     * Whether an expired password may still authenticate via a grace login: by count, and within pwdGraceExpiry if set.
     */
    private function graceAvailable(
        UserPasswordState $state,
        PasswordPolicy $policy,
        ?int $secondsRemaining,
    ): bool {
        if ($this->graceRemaining($state, $policy) === 0) {
            return false;
        }

        $window = $policy->expiration->graceExpiry;
        if ($window === null || $window === 0) {
            return true;
        }

        $secondsSinceExpiry = $secondsRemaining === null ? 0 : -$secondsRemaining;

        return $secondsSinceExpiry <= $window;
    }

    /**
     * @return list<Change>
     */
    private function buildSuccessChanges(
        UserPasswordState $state,
        DateTimeImmutable $now,
        bool $isExpired,
    ): array {
        $changes = [Change::replace(
            PasswordPolicyOid::NAME_PWD_LAST_SUCCESS,
            GeneralizedTime::formatWithFraction($now),
        )];

        if ($state->failureTimes !== []) {
            $changes[] = Change::reset(PasswordPolicyOid::NAME_PWD_FAILURE_TIME);
        }
        if ($state->accountLockedAt !== null && !$state->permanentlyLocked) {
            $changes[] = Change::reset(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME);
        }
        if ($isExpired) {
            $graceTimes = [...$state->graceUseTimes, $this->uniqueTimes->next($state->graceUseTimes)];
            $changes[] = Change::replace(
                PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
                ...self::formatTimes($graceTimes),
            );
        }

        return $changes;
    }

    private function composeSuccessOutcome(
        UserPasswordState $state,
        PasswordPolicy $policy,
        ?int $secondsRemaining,
        bool $isExpired,
    ): PasswordPolicyOutcome {
        $errorCode = $state->mustChangeUnder($policy) ? PwdPolicyError::CHANGE_AFTER_RESET : null;
        $graceWarning = $isExpired
            ? $this->graceRemaining($state, $policy) - 1
            : null;
        $expirationWarning = $isExpired
            ? null
            : $this->expirationWarningSeconds($secondsRemaining, $policy);

        return new PasswordPolicyOutcome(
            denied: false,
            errorCode: $errorCode,
            timeBeforeExpiration: $expirationWarning,
            graceRemaining: $graceWarning,
        );
    }

    private function expirationWarningSeconds(
        ?int $secondsRemaining,
        PasswordPolicy $policy,
    ): ?int {
        $window = $policy->expiration->expireWarning;
        if ($secondsRemaining === null || $window === null || $window === 0) {
            return null;
        }
        if ($secondsRemaining > $window) {
            return null;
        }

        return $secondsRemaining;
    }

    /**
     * An administrative reset under pwdMustChange sets pwdReset; otherwise a prior pwdReset is satisfied and cleared.
     */
    private function buildResetChange(
        UserPasswordState $state,
        PasswordPolicy $policy,
        bool $isSelf,
    ): ?Change {
        if (!$isSelf && $policy->change->mustChange === true) {
            return Change::replace(
                PasswordPolicyOid::NAME_PWD_RESET,
                'TRUE',
            );
        }
        if ($state->mustChange) {
            return Change::reset(PasswordPolicyOid::NAME_PWD_RESET);
        }

        return null;
    }

    /**
     * draft-behera-11 §8.2.7 retains the password being replaced, not the one being set, so the window holds
     * pwdInHistory superseded values alongside the current one.
     *
     * @param list<string> $replacedPasswords
     */
    private function buildHistoryChange(
        array $replacedPasswords,
        UserPasswordState $state,
        PasswordPolicy $policy,
        DateTimeImmutable $now,
    ): ?Change {
        $depth = $policy->quality->inHistory;
        if ($depth === null || $depth === 0) {
            return null;
        }

        $newest = array_map(
            static fn(string $hash): HistoryEntry => HistoryEntry::forStoredPassword(
                $now,
                $hash,
            ),
            $replacedPasswords,
        );
        $retained = array_slice(
            [...$newest, ...$state->history],
            0,
            $depth,
        );

        return Change::replace(
            PasswordPolicyOid::NAME_PWD_HISTORY,
            ...array_map(
                static fn(HistoryEntry $entry): string => $entry->encode(),
                $retained,
            ),
        );
    }

    private function latestOf(
        ?DateTimeImmutable $a,
        ?DateTimeImmutable $b,
    ): ?DateTimeImmutable {
        if ($a === null || $b === null) {
            return $a ?? $b;
        }

        return max(
            $a,
            $b,
        );
    }

    /**
     * @param list<DateTimeImmutable> $instants
     * @return list<string>
     */
    private static function formatTimes(array $instants): array
    {
        return array_values(array_map(
            static fn(DateTimeImmutable $t): string => GeneralizedTime::formatWithFraction($t),
            $instants,
        ));
    }

    private static function denyLocked(): PasswordPolicyOutcome
    {
        return PasswordPolicyOutcome::deny(
            PwdPolicyError::ACCOUNT_LOCKED,
            ResultCode::INVALID_CREDENTIALS,
            self::REFUSED,
        );
    }
}
