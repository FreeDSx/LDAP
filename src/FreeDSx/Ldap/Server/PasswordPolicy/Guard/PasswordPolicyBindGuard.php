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
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AnswerableExceptionInterface;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\UnreadablePasswordPolicyException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OutdatedSchemaException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageBusyException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageResourceExhaustedException;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordBindAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindFailureRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindSuccessRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordPolicyOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\RecordedOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindStrategy\PasswordPolicyBindStrategyInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Applies the password-policy decisions of a bind, or of an old-password check, against the bind strategy's state.
 */
final readonly class PasswordPolicyBindGuard
{
    public function __construct(
        private BindFailureRecorder $failureRecorder,
        private BindSuccessRecorder $successRecorder,
        private PasswordPolicyBindStrategyInterface $strategy,
        private BindOutcomeReporter $reporter,
        private SleeperInterface $sleeper,
        private AccountStateEvaluator $accountStates,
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
        $this->refuseAfterDelay(
            $attempt,
            $outcome,
        );
    }

    /**
     * Refuses an old-password check wherever a bind to the same account would be refused, before verifying it.
     *
     * @throws OperationException when the account is locked and may not yet attempt a bind.
     */
    public function preVerify(PasswordBindAttempt $attempt): void
    {
        $state = $this->strategy->accountState($attempt);

        if ($state->allowsBind()) {
            return;
        }

        $outcome = PasswordPolicyOutcome::refused(PwdPolicyError::ACCOUNT_LOCKED);

        $this->reporter->oldPasswordRefused(
            $attempt,
            $outcome,
            $state,
        );
        $this->refuseAfterDelay(
            $attempt,
            $outcome,
        );
    }

    /**
     * Refuses a bind to an account no policy governs where its own entry disables it.
     *
     * @throws OperationException when the account is disabled or outside its validity window.
     */
    public function preBindUngoverned(
        string $name,
        Entry $entry,
    ): void {
        $state = $this->accountStates->ungovernedStateOf(UserPasswordState::fromEntry($entry));

        if ($state->allowsBind()) {
            return;
        }

        $outcome = PasswordPolicyOutcome::refused(PwdPolicyError::ACCOUNT_LOCKED);

        $this->reporter->ungovernedRefused(
            $name,
            $entry->getDn(),
            $outcome,
            $state,
        );
        self::refuseWith($outcome);
    }

    /**
     * Refuses an old-password check for an account no policy governs wherever a bind to it would be refused.
     *
     * @throws OperationException when the account is disabled or outside its validity window.
     */
    public function preVerifyUngoverned(
        Entry $target,
        TokenInterface $actor,
    ): void {
        $state = $this->accountStates->ungovernedStateOf(UserPasswordState::fromEntry($target));

        if ($state->allowsBind()) {
            return;
        }

        $outcome = PasswordPolicyOutcome::refused(PwdPolicyError::ACCOUNT_LOCKED);

        $this->reporter->ungovernedOldPasswordRefused(
            $target->getDn(),
            $actor,
            $outcome,
            $state,
        );
        self::refuseWith($outcome);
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
     * Records a failed bind or old-password check, then applies the response delay, throwing only on a storage failure.
     *
     * @throws OperationException when the storage fails to record the bind.
     */
    public function recordFailure(PasswordBindAttempt $attempt): void
    {
        $recorded = $this->record(
            $attempt,
            fn(UserPasswordState $state): RecordedOutcome => $this->failureRecorder->record(
                $state,
                $attempt->policy,
            ),
        );

        // A lock that was not stored is not reported as one.
        if ($recorded->outcome->denied && $recorded->stored) {
            $this->reporter->locked($recorded->outcome);
        }
        $this->reporter->changed(
            $attempt,
            $recorded,
        );

        $this->sleeper->sleep($recorded->delaySeconds);
    }

    /**
     * @throws OperationException when the password is expired with no grace logins remaining, or the storage fails.
     */
    public function recordSuccess(PasswordBindAttempt $attempt): void
    {
        $recorded = $this->record(
            $attempt,
            fn(UserPasswordState $current): RecordedOutcome => $this->successRecorder->record(
                $current,
                $attempt->policy,
            ),
        );
        $this->reporter->changed(
            $attempt,
            $recorded,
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
            $recorded,
        );
    }

    /**
     * Stores the bind's state, refusing the bind with the storage's own answer when it fails.
     *
     * @param callable(UserPasswordState): RecordedOutcome $decide
     *
     * @throws OperationException when the storage fails to record the bind.
     */
    private function record(
        PasswordBindAttempt $attempt,
        callable $decide,
    ): RecordedOutcome {
        try {
            return $this->strategy->record(
                $attempt,
                $decide,
            );
        } catch (OutdatedSchemaException|StorageBusyException|StorageResourceExhaustedException $rolledBack) {
            // An answer decided without the stored state would let guesses go uncounted.
            $this->reporter->unrecorded(
                $attempt,
                $rolledBack,
            );
            self::refuse($rolledBack);
        } catch (StorageIoException $lost) {
            self::refuse($lost);
        }
    }

    /**
     * @throws OperationException
     */
    private function refuseAfterDelay(
        PasswordBindAttempt $attempt,
        PasswordPolicyOutcome $outcome,
    ): never {
        // Otherwise a refused account answers measurably faster than a name that does not exist.
        $this->sleeper->sleep($this->failureRecorder->initialDelay($attempt->policy));

        self::refuseWith($outcome);
    }

    /**
     * @throws OperationException
     */
    private static function refuseWith(PasswordPolicyOutcome $outcome): never
    {
        throw new OperationException(
            $outcome->diagnostic,
            $outcome->ldapResultCode,
        );
    }

    /**
     * @throws OperationException
     */
    private static function refuse(AnswerableExceptionInterface $failure): never
    {
        throw new OperationException(
            $failure->getDiagnostic(),
            $failure->getCode(),
            $failure,
        );
    }
}
