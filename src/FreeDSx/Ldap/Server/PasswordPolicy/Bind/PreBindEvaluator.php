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

use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Server\Clock\ClockInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordPolicyOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;

/**
 * Decides whether an account may attempt a bind at all, before its credentials are verified.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PreBindEvaluator
{
    public function __construct(
        private ClockInterface $clock,
        private FailureLockout $lockout,
    ) {}

    /**
     * Lockout check applied before the inner authenticator verifies credentials.
     */
    public function evaluate(
        UserPasswordState $state,
        PasswordPolicy $policy,
    ): PasswordPolicyOutcome {
        return $this->evaluateValidityWindow($state)
            ?? $this->evaluateIdleLockout(
                $state,
                $policy,
            )
            ?? $this->evaluateLocalLockout(
                $state,
                $policy,
            );
    }

    /**
     * Failure-driven lockout check only, for replica-local state that carries no primary-owned validity/idle policy.
     */
    public function evaluateLocalLockout(
        UserPasswordState $state,
        PasswordPolicy $policy,
    ): PasswordPolicyOutcome {
        if ($this->lockout->isLockoutEffective($state, $policy)) {
            return PasswordPolicyOutcome::refused(PwdPolicyError::ACCOUNT_LOCKED);
        }

        return PasswordPolicyOutcome::allow();
    }

    /**
     * Lock an account that has had no successful bind within pwdMaxIdle seconds (draft-behera-10 §5.2.19, §5.3.x).
     */
    private function evaluateIdleLockout(
        UserPasswordState $state,
        PasswordPolicy $policy,
    ): ?PasswordPolicyOutcome {
        $maxIdle = $policy->expiration->maxIdle;

        // draft-behera-11 §7.1 counts idleness from the last successful bind, or the change time before any bind.
        $since = $state->lastSuccess ?? $state->changedAt;

        if ($maxIdle === null || $maxIdle === 0 || $since === null) {
            return null;
        }

        $idleSeconds = $this->clock->now()->getTimestamp() - $since->getTimestamp();

        if ($idleSeconds < $maxIdle) {
            return null;
        }

        return PasswordPolicyOutcome::refused(PwdPolicyError::ACCOUNT_LOCKED);
    }

    /**
     * An account outside its pwdStartTime / pwdEndTime validity window is locked (draft-behera-11 §7.1, §8.1.1).
     */
    private function evaluateValidityWindow(UserPasswordState $state): ?PasswordPolicyOutcome
    {
        $now = $this->clock->now();

        if ($state->startTime !== null && $now < $state->startTime) {
            return PasswordPolicyOutcome::refused(PwdPolicyError::ACCOUNT_LOCKED);
        }
        // draft-behera-11 §7.1 locks at the instant pwdEndTime is reached, not the second after it.
        if ($state->endTime !== null && $now >= $state->endTime) {
            return PasswordPolicyOutcome::refused(PwdPolicyError::ACCOUNT_LOCKED);
        }

        return null;
    }
}
