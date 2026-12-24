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

namespace FreeDSx\Ldap\Server\PasswordModify\NewPassword;

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageSelector;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Config\Replication\ReplicationConfidentiality;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeSecret;
use FreeDSx\Ldap\Server\PasswordModify\Target\TargetEntry;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordModifyAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyChangeGuard;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use SensitiveParameter;

/**
 * Checks the old password and readies the new one, supplied or generated, under the target's password policy.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PasswordReplacement
{
    public function __construct(
        private readonly PasswordStorageSelector $selector,
        private readonly PasswordGenerator $generator,
        private readonly PasswordPolicyChangeGuard $changeGuard,
        private readonly ReplicationConfidentiality $confidentiality,
    ) {}

    /**
     * @throws OperationException
     */
    public function prepare(
        PasswordModifyRequest $request,
        TargetEntry $target,
        AuthenticatedTokenInterface $token,
    ): PreparedPassword {
        $this->assertMayCarry($target);
        // The scheme the target's policy selects, falling back to the server default.
        $service = $this->selector->serviceFor($target->entry);

        $this->verifyOldPassword(
            $request,
            $target,
            $token,
            $service,
        );

        $newPassword = $request->getNewPassword();
        $generated = null;

        if ($newPassword === null) {
            $generated = $this->generator->generateFor($target->entry);
            $newPassword = $generated;
        }
        // Written to the entry hashed, which leaves the stored-password checks no cleartext to measure.
        NodeSecret::assertLongEnough(
            $target->entry->getDn(),
            $newPassword,
        );
        self::assertStorable(
            $newPassword,
            $service,
        );

        $encoded = $service->encode($newPassword);
        $decision = $this->changeGuard->enforce(new PasswordModifyAttempt(
            target: $target->entry,
            newPassword: $newPassword,
            oldPassword: $request->getOldPassword(),
            isSelf: $target->isSelf,
            passwordIsCleartext: true,
            actor: $token,
            oldPasswordVerified: $request->getOldPassword() !== null,
        ));

        return new PreparedPassword(
            $encoded,
            $generated,
            $decision,
        );
    }

    /**
     * Refuses a node's password, supplied or generated, over a connection the replication switch does not accept.
     *
     * @throws OperationException
     */
    private function assertMayCarry(TargetEntry $target): void
    {
        if (!NodeEntry::isNode($target->entry->getDn()) || $this->confidentiality->isSatisfied()) {
            return;
        }

        throw new OperationException(
            'This operation requires a confidential connection.',
            ResultCode::CONFIDENTIALITY_REQUIRED,
        );
    }

    /**
     * @throws OperationException
     */
    private function verifyOldPassword(
        PasswordModifyRequest $request,
        TargetEntry $target,
        AuthenticatedTokenInterface $token,
        PasswordStorageService $service,
    ): void {
        $oldPassword = $request->getOldPassword();

        if ($oldPassword === null) {
            return;
        }

        if (!$target->isSelf) {
            throw new OperationException(
                'The old password can only be verified for your own entry.',
                ResultCode::UNWILLING_TO_PERFORM,
            );
        }

        $this->changeGuard->verifyOldPassword(
            $target->entry,
            $oldPassword,
            $token,
            $service,
        );
    }

    /**
     * Refuses a new password that a bind could not verify or that the configured scheme could not hash.
     *
     * @throws OperationException
     */
    private static function assertStorable(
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
}
