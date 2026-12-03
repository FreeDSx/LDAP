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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Write\EntryUpdateCapture;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Logs the lockout or unlock a write stored on an account, once that write has committed.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AccountChangeReporter
{
    public function __construct(private EventLogger $eventLogger) {}

    /**
     * A capture for a write's account lock, or null when neither event would be logged.
     */
    public function capture(): ?EntryUpdateCapture
    {
        $logged = $this->eventLogger->isEnabled(ServerEvent::PasswordPolicyAccountLocked)
            || $this->eventLogger->isEnabled(ServerEvent::PasswordPolicyAccountUnlocked);

        return $logged
            ? AccountStateChange::capture()
            : null;
    }

    /**
     * @param TokenInterface|array<string, mixed> $subject
     */
    public function report(
        AccountStateChange $change,
        Dn $account,
        TokenInterface|array $subject,
    ): void {
        if ($change->locksOut()) {
            $this->record(
                ServerEvent::PasswordPolicyAccountLocked,
                $change->lockReason,
                $account,
                $subject,
            );
        }
        if ($change->unlocks()) {
            $this->record(
                ServerEvent::PasswordPolicyAccountUnlocked,
                $change->unlockReason,
                $account,
                $subject,
            );
        }
    }

    /**
     * @param TokenInterface|array<string, mixed> $subject
     */
    private function record(
        ServerEvent $event,
        AccountChangeReason $reason,
        Dn $account,
        TokenInterface|array $subject,
    ): void {
        $this->eventLogger->record(
            $event,
            [
                EventContext::TARGET => [EventContext::DN => $account->toString()],
                EventContext::REASON => $reason->value,
            ],
            subject: $subject,
        );
    }
}
