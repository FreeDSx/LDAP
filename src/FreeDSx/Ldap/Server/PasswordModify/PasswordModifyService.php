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

namespace FreeDSx\Ldap\Server\PasswordModify;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AnswerableExceptionInterface;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\ModifyRequest;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeAccess;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorageSelector;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\EntryUpdateCapture;
use FreeDSx\Ldap\Server\Backend\Write\Routing\ReservedContextWriteGuard;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeSecret;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReason;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateChange;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordModifyAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\OperationalChanges;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordChangeDecision;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordPolicyOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyChangeGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyContext;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use SensitiveParameter;

/**
 * Performs the RFC 3062 password change.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class PasswordModifyService
{
    public function __construct(
        private PasswordModifyTargetResolver $targetResolver,
        private AccessControlInterface $accessControl,
        private WriteHandlerInterface $writeDispatcher,
        private PasswordStorageSelector $selector,
        private AccountChangeReporter $accountChanges,
        private ReservedContextWriteGuard $reservedContexts,
        private PasswordGenerator $generator,
        private ?PasswordPolicyChangeGuard $changeGuard = null,
        private ?PasswordPolicyContext $passwordPolicyContext = null,
    ) {}

    /**
     * @throws OperationException
     * @throws AnswerableExceptionInterface when the target cannot be read or resolved to one entry.
     */
    public function change(
        PasswordModifyRequest $request,
        AuthenticatedTokenInterface $token,
        ControlBag $controls,
    ): PasswordModifyResult {
        $lookupFailure = null;
        try {
            $found = $this->targetResolver->find(
                $request,
                $token,
            );
        } catch (AnswerableExceptionInterface $e) {
            if (!$this->targetResolver->isNamed($request)) {
                throw $e;
            }
            // A failed lookup of a named target is reported only after the access checks below.
            $lookupFailure = $e;
            $found = null;
        }
        $isSelf = $found !== null && $this->isSelf(
            $token,
            $found->getDn(),
        );

        // Checked first, so a session that must change its own password learns nothing about other entries.
        $this->assertSelfChangeWhenMustChange(
            $token,
            $isSelf,
        );

        // Authorized ahead of reporting the absence, so a missing entry cannot be told from a forbidden one.
        $this->authorizeRequest(
            $token,
            $found?->getDn() ?? new Dn(''),
        );

        if ($found === null) {
            throw $lookupFailure ?? new OperationException(
                'The target entry does not exist.',
                ResultCode::NO_SUCH_OBJECT,
            );
        }

        $entry = $found;
        $targetDn = $entry->getDn();

        // The change is written as the system, which no guard on the client's own writes would see.
        $this->reservedContexts->assertWritable(new ModifyRequest($targetDn));

        // The scheme the target's policy selects, falling back to the server default.
        $service = $this->selector->serviceFor($entry);

        $this->verifyOldPassword(
            $request,
            $entry,
            $isSelf,
            $service,
            $token,
        );

        $newPassword = $request->getNewPassword();
        $generated = null;

        if ($newPassword === null) {
            $generated = $this->generator->generateFor($entry);
            $newPassword = $generated;
        }
        // Written to the entry hashed, which leaves the stored-password checks no cleartext to measure.
        NodeSecret::assertLongEnough(
            $targetDn,
            $newPassword,
        );
        $this->assertNewPasswordStorable(
            $newPassword,
            $service,
        );

        $encoded = $service->encode($newPassword);
        $decision = $this->changeGuard?->enforce(new PasswordModifyAttempt(
            target: $entry,
            newPassword: $newPassword,
            oldPassword: $request->getOldPassword(),
            isSelf: $isSelf,
            passwordIsCleartext: true,
            actor: $token,
            oldPasswordVerified: $request->getOldPassword() !== null,
        )) ?? PasswordChangeDecision::none();

        $this->applyPasswordChange(
            $targetDn,
            $encoded,
            $decision->changes,
            $token,
            $controls,
        );
        $this->changeGuard?->reportStored(
            $decision,
            $targetDn,
        );

        // A successful self-change satisfies any pwdReset requirement, so lift the session restriction immediately.
        if ($isSelf) {
            $token->clearMustChangePassword();
        }

        return new PasswordModifyResult(
            $targetDn,
            $generated,
        );
    }

    private function isSelf(
        AuthenticatedTokenInterface $token,
        Dn $targetDn,
    ): bool {
        return $token->getResolvedDn()->normalizedString() === $targetDn->normalizedString();
    }

    /**
     * A pwdReset identity may only change its own password; an exop targeting another entry is refused
     * (draft-behera-10 §8.1.2).
     *
     * @throws OperationException
     */
    private function assertSelfChangeWhenMustChange(
        AuthenticatedTokenInterface $token,
        bool $isSelf,
    ): void {
        if ($isSelf || !$token->mustChangePassword()) {
            return;
        }

        $outcome = PasswordPolicyOutcome::deny(
            PwdPolicyError::CHANGE_AFTER_RESET,
            ResultCode::UNWILLING_TO_PERFORM,
            'The password must be changed before any other operation is permitted.',
        );
        $this->passwordPolicyContext?->setOutcome($outcome);

        throw new OperationException(
            $outcome->diagnostic,
            $outcome->ldapResultCode,
        );
    }

    /**
     * @throws OperationException
     */
    private function authorizeRequest(
        AuthenticatedTokenInterface $token,
        Dn $targetDn,
    ): void {
        $this->accessControl->authorizeOperation(
            OperationType::PasswordModify,
            $token,
            $targetDn,
        );
        $this->accessControl->authorizeAttribute(
            $token,
            $targetDn,
            'userPassword',
            AttributeAccess::Write,
        );
    }

    /**
     * @throws OperationException
     */
    private function verifyOldPassword(
        PasswordModifyRequest $request,
        Entry $entry,
        bool $isSelf,
        PasswordStorageService $service,
        AuthenticatedTokenInterface $token,
    ): void {
        $oldPassword = $request->getOldPassword();

        if ($oldPassword === null) {
            return;
        }

        if (!$isSelf) {
            throw new OperationException(
                'The old password can only be verified for your own entry.',
                ResultCode::UNWILLING_TO_PERFORM,
            );
        }

        if ($this->changeGuard !== null) {
            $this->changeGuard->verifyOldPassword(
                $entry,
                $oldPassword,
                $token,
                $service,
            );

            return;
        }

        $matches = $this->matchesStoredPassword(
            $entry,
            $oldPassword,
            $service,
        );

        if ($matches) {
            return;
        }

        throw new OperationException(
            PasswordAuthenticatableInterface::INVALID_CREDENTIALS,
            ResultCode::INVALID_CREDENTIALS,
        );
    }

    /**
     * Whether the old password verifies against a value a bind would read.
     */
    private function matchesStoredPassword(
        Entry $entry,
        #[SensitiveParameter]
        string $oldPassword,
        PasswordStorageService $service,
    ): bool {
        $stored = $entry->get(
            'userPassword',
            true,
        )?->getValues() ?? [];

        foreach ($stored as $value) {
            if ($service->verify($oldPassword, $value, $entry->getDn())) {
                return true;
            }
        }

        return false;
    }

    /**
     * Refuses a new password that a bind could not verify or that the configured scheme could not hash.
     *
     * @throws OperationException
     */
    private function assertNewPasswordStorable(
        #[SensitiveParameter]
        string $newPassword,
        PasswordStorageService $service,
    ): void {
        if ($newPassword === '') {
            throw new OperationException(
                'The new password is empty.',
                ResultCode::CONSTRAINT_VIOLATION,
            );
        }
        if (!$service->isWithinMaxLength($newPassword)) {
            throw new OperationException(
                'The new password is longer than the configured hash limits allow.',
                ResultCode::CONSTRAINT_VIOLATION,
            );
        }
        if ($service->isHashable($newPassword)) {
            return;
        }

        throw new OperationException(
            'The configured hash scheme cannot hash the new password in full.',
            ResultCode::CONSTRAINT_VIOLATION,
        );
    }

    /**
     * @throws OperationException
     */
    private function applyPasswordChange(
        Dn $targetDn,
        string $encoded,
        OperationalChanges $deltas,
        AuthenticatedTokenInterface $token,
        ControlBag $controls,
    ): void {
        $capture = $this->accountChanges->capture();

        // The policy's bookkeeping rides as system changes, applied against the entry as it stands at the write.
        $this->writeDispatcher->handle(
            new UpdateCommand(
                $targetDn,
                [
                    Change::replace(
                        'userPassword',
                        $encoded,
                    ),
                ],
                $deltas->changes,
            ),
            WriteContext::passwordChange(
                $token,
                $controls,
            )->withUpdateCapture($capture),
        );

        $this->reportStored(
            $capture,
            $targetDn,
            $token,
        );
    }

    /**
     * Logs the unlock the password change stored, naming who changed the password.
     */
    private function reportStored(
        ?EntryUpdateCapture $capture,
        Dn $targetDn,
        AuthenticatedTokenInterface $token,
    ): void {
        $change = $capture === null
            ? null
            : AccountStateChange::fromCapture(
                $capture,
                AccountChangeReason::PasswordChange,
                AccountChangeReason::PasswordChange,
            );

        if ($change === null) {
            return;
        }

        $this->accountChanges->report(
            $change,
            $targetDn,
            $token,
        );
    }
}
