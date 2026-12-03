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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Guard;

use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\UnreadablePasswordPolicyException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordBindAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindFailureRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindSuccessRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordPolicyOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\RecordedOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindStrategy\PasswordPolicyBindStrategyInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;

/**
 * Applies the bind-time password-policy decisions against the state supplied by the configured bind strategy.
 */
final readonly class PasswordPolicyBindGuard
{
    public function __construct(
        private BindFailureRecorder $failureRecorder,
        private BindSuccessRecorder $successRecorder,
        private PasswordPolicyBindStrategyInterface $strategy,
        private BindOutcomeReporter $reporter,
        private SleeperInterface $sleeper,
    ) {}

    /**
     * @throws OperationException when the account is locked and may not yet attempt a bind.
     */
    public function preBind(PasswordBindAttempt $attempt): void
    {
        $state = $this->strategy->accountState($attempt);

        if ($state->allowsBind()) {
            return;
        }

        // The client sees every refusing state as a lock.
        $outcome = PasswordPolicyOutcome::refused(PwdPolicyError::ACCOUNT_LOCKED);

        $this->reporter->refused(
            $attempt,
            $outcome,
            $state,
        );
        // Otherwise a refused account answers measurably faster than a name that does not exist.
        $this->sleeper->sleep($this->failureRecorder->initialDelay($attempt->policy));

        throw new OperationException(
            $outcome->diagnostic,
            $outcome->ldapResultCode,
        );
    }

    /**
     * Refuses a bind whose governing policy cannot be used, answering as a wrong password does.
     *
     * @throws OperationException
     */
    public function refuseUnreadablePolicy(
        string $name,
        Dn $dn,
        UnreadablePasswordPolicyException $cause,
        ?PasswordPolicy $defaultPolicy,
    ): never {
        $this->reporter->unreadable(
            $name,
            $dn,
            $cause,
        );
        // Otherwise the refusal answers measurably faster than a name that does not exist.
        $this->delayUnknownIdentity($defaultPolicy);

        throw new OperationException(
            PasswordAuthenticatableInterface::INVALID_CREDENTIALS,
            ResultCode::INVALID_CREDENTIALS,
        );
    }

    /**
     * Applies the same delay a real account earns, so a bind against a name that does not exist is not measurably
     * faster than one against a name that does.
     */
    public function delayUnknownIdentity(?PasswordPolicy $policy): void
    {
        if ($policy === null) {
            return;
        }

        $this->sleeper->sleep($this->failureRecorder->initialDelay($policy));
    }

    /**
     * Records a failed bind but never throws (the caller re-throws the credential error), then applies the response delay.
     */
    public function recordFailure(PasswordBindAttempt $attempt): void
    {
        $recorded = $this->strategy->record(
            $attempt,
            fn(UserPasswordState $state): RecordedOutcome => $this->failureRecorder->record(
                $state,
                $attempt->policy,
            ),
        );

        // A lock that was not stored is not reported as one.
        if ($recorded->outcome->denied && $recorded->stored) {
            $this->reporter->locked(
                $attempt,
                $recorded->outcome,
            );
        }

        $this->sleeper->sleep($recorded->delaySeconds);
    }

    /**
     * @throws OperationException when the password is expired with no grace logins remaining.
     */
    public function recordSuccess(PasswordBindAttempt $attempt): void
    {
        $state = null;
        $recorded = $this->strategy->record(
            $attempt,
            function (UserPasswordState $current) use ($attempt, &$state): RecordedOutcome {
                $state = $current;

                return $this->successRecorder->record(
                    $current,
                    $attempt->policy,
                );
            },
        );
        $outcome = $recorded->outcome;

        if ($outcome->denied) {
            $this->reporter->expired(
                $attempt,
                $outcome,
            );

            throw new OperationException(
                $outcome->diagnostic,
                $outcome->ldapResultCode,
            );
        }

        $this->reporter->succeeded(
            $attempt,
            $state ?? $attempt->state,
            $recorded,
        );
    }
}
