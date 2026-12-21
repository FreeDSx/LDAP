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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Account;

use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\FailureLockout;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ExpirationState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ValidityWindow;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;

/**
 * Derives an account's state from its password policy state.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AccountStateEvaluator
{
    public function __construct(
        private ClockInterface $clock,
        private FailureLockout $lockout,
    ) {}

    /**
     * The highest-ranked state the account is in.
     */
    public function stateOf(
        UserPasswordState $state,
        PasswordPolicy $policy,
    ): AccountState {
        $lockState = $this->lockStateOf(
            $state,
            $policy,
        );

        if (!$lockState->allowsBind()) {
            return $lockState;
        }

        return $this->windowStateOf($state->validity)
            ?? $this->idleStateOf(
                $state->expiration,
                $policy,
            )
            ?? AccountState::Active;
    }

    /**
     * The states an account's own entry decides with no policy governing it: a disable and the validity window.
     */
    public function ungovernedStateOf(UserPasswordState $state): AccountState
    {
        if ($state->lockout->permanentlyLocked) {
            return AccountState::Disabled;
        }

        return $this->windowStateOf($state->validity) ?? AccountState::Active;
    }

    /**
     * The lock alone, for replica-local state that carries no validity window or idle time of its own.
     */
    public function lockStateOf(
        UserPasswordState $state,
        PasswordPolicy $policy,
    ): AccountState {
        if ($state->lockout->permanentlyLocked) {
            return AccountState::Disabled;
        }

        $lockedOut = $this->lockout->isLockoutEffective(
            $state,
            $policy,
        );

        return $lockedOut
            ? AccountState::LockedOut
            : AccountState::Active;
    }

    /**
     * Outside its pwdStartTime / pwdEndTime validity window an account may not bind (draft-behera-11 §7.1, §8.1.1).
     */
    private function windowStateOf(ValidityWindow $validity): ?AccountState
    {
        $now = $this->clock->now();

        if ($validity->startTime !== null && $now < $validity->startTime) {
            return AccountState::NotYetValid;
        }
        // draft-behera-11 §7.1 locks at the instant pwdEndTime is reached, not the second after it.
        if ($validity->endTime !== null && $now >= $validity->endTime) {
            return AccountState::NoLongerValid;
        }

        return null;
    }

    /**
     * An account with no successful bind within pwdMaxIdle seconds may not bind (draft-behera-10 §5.2.19, §5.3.x).
     */
    private function idleStateOf(
        ExpirationState $expiration,
        PasswordPolicy $policy,
    ): ?AccountState {
        $maxIdle = $policy->expiration->maxIdle;

        // draft-behera-11 §7.1 names only the last bind and the change time; an entry with neither idles from its creation.
        $since = $expiration->lastSuccess ?? $expiration->changedAt ?? $expiration->createdAt;

        if ($maxIdle === null || $maxIdle === 0 || $since === null) {
            return null;
        }

        $idleSeconds = $this->clock->now()->getTimestamp() - $since->getTimestamp();

        if ($idleSeconds < $maxIdle) {
            return null;
        }

        return AccountState::Idle;
    }
}
