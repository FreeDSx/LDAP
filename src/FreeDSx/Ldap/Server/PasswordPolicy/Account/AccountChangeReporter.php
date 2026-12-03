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
 * Logs the lockout, unlock, disable or enable a write stored on an account, once that write has committed.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AccountChangeReporter
{
    private const EVENTS = [
        ServerEvent::PasswordPolicyAccountLocked,
        ServerEvent::PasswordPolicyAccountUnlocked,
        ServerEvent::PasswordPolicyAccountDisabled,
        ServerEvent::PasswordPolicyAccountEnabled,
    ];

    public function __construct(private EventLogger $eventLogger) {}

    /**
     * A capture for a write's account lock, or null when none of the account events would be logged.
     */
    public function capture(): ?EntryUpdateCapture
    {
        foreach (self::EVENTS as $event) {
            if ($this->eventLogger->isEnabled($event)) {
                return AccountStateChange::capture();
            }
        }

        return null;
    }

    /**
     * @param TokenInterface|array<string, mixed> $subject
     */
    public function report(
        AccountStateChange $change,
        Dn $account,
        TokenInterface|array $subject,
    ): void {
        if ($change->disables()) {
            $this->record(
                ServerEvent::PasswordPolicyAccountDisabled,
                [],
                $account,
                $subject,
            );
        }
        if ($change->enables()) {
            $this->record(
                ServerEvent::PasswordPolicyAccountEnabled,
                [],
                $account,
                $subject,
            );
        }
        if ($change->locksOut()) {
            $this->record(
                ServerEvent::PasswordPolicyAccountLocked,
                [EventContext::REASON => $change->lockReason->value],
                $account,
                $subject,
            );
        }
        if ($change->unlocks()) {
            $this->record(
                ServerEvent::PasswordPolicyAccountUnlocked,
                [EventContext::REASON => $change->unlockReason->value],
                $account,
                $subject,
            );
        }
    }

    /**
     * @param array<string, string> $context
     * @param TokenInterface|array<string, mixed> $subject
     */
    private function record(
        ServerEvent $event,
        array $context,
        Dn $account,
        TokenInterface|array $subject,
    ): void {
        $this->eventLogger->record(
            $event,
            [
                EventContext::TARGET => [EventContext::DN => $account->toString()],
                ...$context,
            ],
            subject: $subject,
        );
    }
}
