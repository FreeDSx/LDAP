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
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\FailureLockout;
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
     * The diagnostic for a refused account, identical to a wrong password's.
     */
    private const REFUSED = 'Invalid credentials.';

    public function __construct(
        private ClockInterface $clock,
        private PasswordChangeConstraintChain $changeConstraints,
        private UniquePolicyTimeFactory $uniqueTimes,
        private FailureLockout $lockout,
    ) {}

    /**
     * Lockout check applied before the inner authenticator verifies credentials.
     */
    public function evaluatePreBind(
        UserPasswordState $state,
        PasswordPolicy $policy,
    ): PasswordPolicyOutcome {
        return $this->evaluateValidityWindow($state)
            ?? $this->evaluateIdleLockout($state, $policy)
            ?? ($this->lockout->isLockoutEffective($state, $policy)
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
        return $this->lockout->isLockoutEffective($state, $policy)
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
            $this->lockout->isLockoutEffective($state, $policy) => false,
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
