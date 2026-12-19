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
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\OperationalChanges;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordPolicyOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\RecordedOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\UniquePolicyTimeFactory;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;

/**
 * Records a successful bind against the account, applying password expiry, grace logins and the warnings they carry.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class BindSuccessRecorder
{
    public function __construct(
        private ClockInterface $clock,
        private UniquePolicyTimeFactory $uniqueTimes,
        private LastSuccessPrecision $precision,
    ) {}

    /**
     * May deny if the password is expired and no grace remains; otherwise clears failures / lockout and surfaces any
     * warning (expiration, grace, reset).
     */
    public function record(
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
            return self::expiredWithoutGrace();
        }

        $changes = $this->buildSuccessChanges(
            $state,
            $policy,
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
     * A bind on an expired password with no grace login left is refused and records nothing.
     */
    private static function expiredWithoutGrace(): RecordedOutcome
    {
        return new RecordedOutcome(
            PasswordPolicyOutcome::deny(
                PwdPolicyError::PASSWORD_EXPIRED,
                ResultCode::INVALID_CREDENTIALS,
                'Password has expired.',
            ),
            OperationalChanges::none(),
        );
    }

    /**
     * Seconds remaining until pwdChangedTime + pwdMaxAge, negative once expired, or null when expiration isn't
     * configured or pwdChangedTime is missing.
     */
    private function secondsUntilExpiration(
        UserPasswordState $state,
        PasswordPolicy $policy,
    ): ?int {
        $maxAge = $policy->expiration->maxAge;

        $changedAt = $state->expiration->changedAt;
        if ($maxAge === null || $maxAge === 0 || $changedAt === null) {
            return null;
        }

        $age = $this->clock->now()->getTimestamp()
            - $changedAt->getTimestamp();

        return $maxAge - $age;
    }

    /**
     * Number of grace logins still available, 0 when none are left or none are configured.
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
            $limit - count($state->expiration->graceUseTimes),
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
        $secondsSinceExpiry = $secondsRemaining === null
            ? 0
            : -$secondsRemaining;

        return $secondsSinceExpiry <= $window;
    }

    /**
     * The changes a success stores, leaving out a pwdLastSuccess stamp that alone would be written while still recent.
     *
     * @return list<Change>
     */
    private function buildSuccessChanges(
        UserPasswordState $state,
        PasswordPolicy $policy,
        DateTimeImmutable $now,
        bool $isExpired,
    ): array {
        $changes = $this->stateChanges(
            $state,
            $isExpired,
        );

        if ($changes === [] && $this->precision->covers($state->expiration->lastSuccess, $now, $policy)) {
            return [];
        }

        return [
            Change::replace(
                PasswordPolicyOid::NAME_PWD_LAST_SUCCESS,
                GeneralizedTime::formatWithFraction($now),
            ),
            ...$changes,
        ];
    }

    /**
     * The failures, lock and grace logins a success changes.
     *
     * @return list<Change>
     */
    private function stateChanges(
        UserPasswordState $state,
        bool $isExpired,
    ): array {
        $changes = [];

        if ($state->lockout->failureTimes !== []) {
            $changes[] = Change::reset(PasswordPolicyOid::NAME_PWD_FAILURE_TIME);
        }
        if ($state->lockout->lockedAt !== null && !$state->lockout->permanentlyLocked) {
            $changes[] = Change::reset(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME);
        }
        if ($isExpired) {
            $graceUseTimes = $state->expiration->graceUseTimes;
            $graceTimes = [...$graceUseTimes, $this->uniqueTimes->next($graceUseTimes)];
            $changes[] = Change::replace(
                PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
                ...array_map(
                    GeneralizedTime::formatWithFraction(...),
                    $graceTimes,
                ),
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
        $errorCode = $state->change->mustChangeUnder($policy) ? PwdPolicyError::CHANGE_AFTER_RESET : null;
        $graceWarning = $isExpired
            ? $this->graceRemaining(
                $state,
                $policy,
            ) - 1
            : null;
        $expirationWarning = $isExpired
            ? null
            : $this->expirationWarningSeconds(
                $secondsRemaining,
                $policy,
            );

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
}
