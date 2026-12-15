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
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\EntryUpdateCapture;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\PasswordModify\NewPassword\PreparedPassword;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReason;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateChange;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyChangeGuard;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;

/**
 * Stores a prepared password with the policy's bookkeeping, then reports what the change did to the account.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PasswordChangeWriter
{
    public function __construct(
        private readonly WriteHandlerInterface $writeDispatcher,
        private readonly AccountChangeReporter $accountChanges,
        private readonly PasswordPolicyChangeGuard $changeGuard,
    ) {}

    /**
     * @throws OperationException
     */
    public function write(
        Dn $targetDn,
        PreparedPassword $prepared,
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
                        $prepared->encoded,
                    ),
                ],
                $prepared->decision->changes->changes,
            ),
            WriteContext::passwordChange(
                $token,
                $controls,
            )->withUpdateCapture($capture),
        );

        $this->reportUnlock(
            $capture,
            $targetDn,
            $token,
        );
        $this->changeGuard->reportStored(
            $prepared->decision,
            $targetDn,
        );
    }

    /**
     * Logs the unlock the password change stored, naming who changed the password.
     */
    private function reportUnlock(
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
