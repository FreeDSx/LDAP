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
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\PasswordPolicyException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordBindAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordModifyAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeConstraintChain;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordChangeDecision;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordPolicyOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordChangeRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyContext;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use SensitiveParameter;

/**
 * Enforces password policy on a password change, returning deltas to persist alongside it.
 */
final readonly class PasswordPolicyChangeGuard
{
    public function __construct(
        private PasswordChangeConstraintChain $changeConstraints,
        private PasswordChangeRecorder $changeRecorder,
        private PasswordPolicyResolver $resolver,
        private PasswordPolicyContext $context,
        private EventLogger $eventLogger,
        private PasswordStorageService $passwordStorage,
        private PasswordPolicyBindGuard $bindGuard,
    ) {}

    /**
     * @throws OperationException|PasswordPolicyException when the new password violates the governing policy.
     */
    public function enforce(PasswordModifyAttempt $attempt): PasswordChangeDecision
    {
        return $this->enforceAll([$attempt]);
    }

    /**
     * Validate every new value of a multi-valued password set against the same target and return the combined deltas.
     *
     * @param non-empty-list<PasswordModifyAttempt> $attempts one per new password value being set
     * @throws OperationException|PasswordPolicyException when any new value violates the governing policy.
     */
    public function enforceAll(array $attempts): PasswordChangeDecision
    {
        $primary = $attempts[0];
        $policy = $this->resolver->resolveFor($primary->target);
        if ($policy === null) {
            return PasswordChangeDecision::none();
        }

        $state = UserPasswordState::fromEntry($primary->target);
        // The values being replaced serve both §8.2.6's current-password check and §8.2.7's history rotation.
        // An entry created by this same operation holds the new values, not superseded ones.
        $replaced = $primary->isNewEntry
            ? []
            : self::untaggedValues(
                $primary->target,
                $policy->pwdAttribute,
            );

        $this->assertAllowed(
            $this->changeConstraints->evaluateBeforeVerification($this->changeAttemptFor(
                $primary,
                $state,
                $policy,
                $replaced,
            )),
            $primary->target,
            $primary->actor,
        );
        $this->assertSafeModifyCredential(
            $policy,
            $primary,
            $replaced,
        );

        foreach ($attempts as $attempt) {
            $this->assertAllowed(
                $this->changeConstraints->evaluateAfterVerification($this->changeAttemptFor(
                    $attempt,
                    $state,
                    $policy,
                    $replaced,
                )),
                $attempt->target,
                $attempt->actor,
            );
        }

        return new PasswordChangeDecision(
            $this->changeRecorder->record(
                $replaced,
                $state,
                $policy,
                $primary->isSelf,
            ),
            $state->change->unreadableHistoryValues > 0 && ($policy->quality->inHistory ?? 0) > 0,
        );
    }

    /**
     * The history a removal of the password stores with it, so the removed value cannot be set again straight after.
     */
    public function recordRemoval(Entry $target): PasswordChangeDecision
    {
        $policy = $this->resolver->resolveFor($target);

        if ($policy === null) {
            return PasswordChangeDecision::none();
        }

        $state = UserPasswordState::fromEntry($target);
        $changes = $this->changeRecorder->recordRemoval(
            self::untaggedValues(
                $target,
                $policy->pwdAttribute,
            ),
            $state,
            $policy,
        );

        return new PasswordChangeDecision(
            $changes,
            !$changes->isEmpty() && $state->change->unreadableHistoryValues > 0,
        );
    }

    /**
     * Refuses a session that must change its own password from targeting another entry (draft-behera-10 §8.1.2).
     *
     * @throws OperationException
     */
    public function assertMayTarget(
        AuthenticatedTokenInterface $actor,
        bool $isSelf,
    ): void {
        if ($isSelf || !$actor->mustChangePassword()) {
            return;
        }

        $outcome = PasswordPolicyOutcome::deny(
            PwdPolicyError::CHANGE_AFTER_RESET,
            ResultCode::UNWILLING_TO_PERFORM,
            'The password must be changed before any other operation is permitted.',
        );
        $this->context->setOutcome($outcome);

        throw new OperationException(
            $outcome->diagnostic,
            $outcome->ldapResultCode,
        );
    }

    /**
     * Warns of the history values a stored change dropped, naming only the entry and the attribute.
     */
    public function reportStored(
        PasswordChangeDecision $decision,
        Dn $target,
    ): void {
        if (!$decision->dropsUnreadableHistory) {
            return;
        }

        $this->eventLogger->record(
            ServerEvent::PasswordPolicyHistoryUnreadable,
            [
                EventContext::TARGET => [EventContext::DN => $target->toString()],
                EventContext::ATTRIBUTE => PasswordPolicyOid::NAME_PWD_HISTORY,
            ],
        );
    }

    /**
     * Verifies the old password an identity supplies for its own entry, under the policy governing it when there is one.
     *
     * @throws OperationException
     */
    public function verifyOldPassword(
        Entry $target,
        #[SensitiveParameter]
        string $oldPassword,
        TokenInterface $actor,
        PasswordStorageService $service,
    ): void {
        $policy = $this->resolver->resolveFor($target);

        if ($policy === null) {
            $this->bindGuard->preVerifyUngoverned(
                $target,
                $actor,
            );
            $this->assertMatches(
                $oldPassword,
                self::untaggedValues(
                    $target,
                    AttributeTypeOid::NAME_USER_PASSWORD,
                ),
                $target->getDn(),
                $service,
            );

            return;
        }

        $this->assertAllowed(
            $this->changeConstraints->evaluateBeforeVerification(new PasswordChangeAttempt(
                newPassword: '',
                oldPassword: $oldPassword,
                state: UserPasswordState::fromEntry($target),
                policy: $policy,
                isSelf: true,
            )),
            $target,
            $actor,
        );
        $this->checkOldPassword(
            $target,
            $policy,
            $oldPassword,
            self::untaggedValues(
                $target,
                $policy->pwdAttribute,
            ),
            $actor,
            $service,
        );
    }

    /**
     * Refuses checking an old password supplied for an account a bind would be refused for.
     *
     * @throws OperationException
     */
    public function assertOldPasswordCheckable(
        Entry $target,
        TokenInterface $actor,
    ): void {
        $policy = $this->resolver->resolveFor($target);

        if ($policy === null) {
            $this->bindGuard->preVerifyUngoverned(
                $target,
                $actor,
            );

            return;
        }

        $this->bindGuard->preVerify($this->oldPasswordAttempt(
            $target,
            $policy,
            $actor,
        ));
    }

    /**
     * Counts an old password that verified as none of the account's as a failed authentication.
     *
     * @throws OperationException when the storage fails to record the failure.
     */
    public function recordWrongOldPassword(
        Entry $target,
        TokenInterface $actor,
    ): void {
        $policy = $this->resolver->resolveFor($target);

        if ($policy === null) {
            return;
        }

        $this->recordGuess($this->oldPasswordAttempt(
            $target,
            $policy,
            $actor,
        ));
    }

    /**
     * Verifies the existing password a self change supplies under pwdSafeModify.
     *
     * @param list<string> $current
     *
     * @throws OperationException
     */
    private function assertSafeModifyCredential(
        PasswordPolicy $policy,
        PasswordModifyAttempt $attempt,
        array $current,
    ): void {
        $oldPassword = $attempt->oldPassword;

        if (!$attempt->isSelf || $attempt->oldPasswordVerified || $policy->change->safeModify !== true) {
            return;
        }

        // Its absence is refused by the constraints before this.
        if ($oldPassword === null || $oldPassword === '') {
            return;
        }

        $this->checkOldPassword(
            $attempt->target,
            $policy,
            $oldPassword,
            $current,
            $attempt->actor,
            $this->passwordStorage,
        );
    }

    /**
     * Refuses an account that cannot bind, then a wrong old password, counting it as a failed authentication.
     *
     * @param list<string> $current
     *
     * @throws OperationException
     */
    private function checkOldPassword(
        Entry $target,
        PasswordPolicy $policy,
        #[SensitiveParameter]
        string $oldPassword,
        array $current,
        ?TokenInterface $actor,
        PasswordStorageService $service,
    ): void {
        $attempt = $this->oldPasswordAttempt(
            $target,
            $policy,
            $actor,
        );
        // Refused ahead of verifying, which leaves a locked account no guesses to test.
        $this->bindGuard->preVerify($attempt);

        if ($this->matchesAny($oldPassword, $current, $target->getDn(), $service)) {
            return;
        }

        // Set first, letting a lockout the failure trips replace it in the response control.
        $this->context->setOutcome(new PasswordPolicyOutcome(
            denied: true,
            ldapResultCode: ResultCode::INVALID_CREDENTIALS,
            diagnostic: PasswordAuthenticatableInterface::INVALID_CREDENTIALS,
        ));
        $this->recordGuess($attempt);

        self::refuseOldPassword();
    }

    /**
     * @throws OperationException when the storage fails to record the failure.
     */
    private function recordGuess(PasswordBindAttempt $attempt): void
    {
        $this->eventLogger->record(
            ServerEvent::PasswordPolicyChangeRejected,
            [EventContext::TARGET => [EventContext::DN => $attempt->dn->toString()]],
            subject: $attempt->actor,
        );

        // A wrong old password is a guess at the account's password, counted as a failed bind is.
        if ($attempt->policy->lockout->actsOnFailures()) {
            $this->bindGuard->recordFailure($attempt);
        }
    }

    /**
     * @param list<string> $current
     *
     * @throws OperationException
     */
    private function assertMatches(
        #[SensitiveParameter]
        string $oldPassword,
        array $current,
        Dn $owner,
        PasswordStorageService $service,
    ): void {
        if (!$this->matchesAny($oldPassword, $current, $owner, $service)) {
            self::refuseOldPassword();
        }
    }

    /**
     * @param list<string> $current
     */
    private function matchesAny(
        #[SensitiveParameter]
        string $oldPassword,
        array $current,
        Dn $owner,
        PasswordStorageService $service,
    ): bool {
        foreach ($current as $stored) {
            if ($service->verify($oldPassword, $stored, $owner)) {
                return true;
            }
        }

        return false;
    }

    /**
     * The values a bind reads, which never include those under an attribute option.
     *
     * @return list<string>
     */
    private static function untaggedValues(
        Entry $entry,
        string $attribute,
    ): array {
        return array_values($entry->get(
            $attribute,
            true,
        )?->getValues() ?? []);
    }

    /**
     * @throws OperationException
     */
    private static function refuseOldPassword(): never
    {
        throw new OperationException(
            PasswordAuthenticatableInterface::INVALID_CREDENTIALS,
            ResultCode::INVALID_CREDENTIALS,
        );
    }

    /**
     * @param list<string> $current
     */
    private function changeAttemptFor(
        PasswordModifyAttempt $attempt,
        UserPasswordState $state,
        PasswordPolicy $policy,
        array $current,
    ): PasswordChangeAttempt {
        return new PasswordChangeAttempt(
            newPassword: $attempt->newPassword,
            oldPassword: $attempt->oldPassword,
            state: $state,
            policy: $policy,
            isSelf: $attempt->isSelf,
            passwordIsCleartext: $attempt->passwordIsCleartext,
            currentPasswords: $current,
        );
    }

    private function oldPasswordAttempt(
        Entry $target,
        PasswordPolicy $policy,
        ?TokenInterface $actor,
    ): PasswordBindAttempt {
        return new PasswordBindAttempt(
            name: $target->getDn()->toString(),
            dn: $target->getDn(),
            uuid: $target->getUuidOrFail(),
            state: UserPasswordState::fromEntry($target),
            policy: $policy,
            actor: $actor,
        );
    }

    /**
     * @throws OperationException
     */
    private function assertAllowed(
        PasswordPolicyOutcome $outcome,
        Entry $target,
        ?TokenInterface $actor,
    ): void {
        if (!$outcome->denied) {
            return;
        }

        $this->context->setOutcome($outcome);
        $this->eventLogger->record(
            ServerEvent::PasswordPolicyChangeRejected,
            [EventContext::TARGET => [EventContext::DN => $target->getDn()->toString()]],
            subject: $actor,
        );

        throw new OperationException(
            $outcome->diagnostic,
            $outcome->ldapResultCode,
        );
    }
}
