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
use FreeDSx\Ldap\Exception\UnreadablePasswordPolicyException;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountState;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordBindAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordPolicyOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\RecordedOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyContext;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;

/**
 * Reports a bind's password-policy outcome to the response control and the event log.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class BindOutcomeReporter
{
    public function __construct(
        private PasswordPolicyContext $context,
        private EventLogger $eventLogger,
        private bool $reportAccountLock = false,
    ) {}

    /**
     * Reports a bind its account's state refused, naming that state.
     */
    public function refused(
        PasswordBindAttempt $attempt,
        PasswordPolicyOutcome $outcome,
        AccountState $state,
    ): void {
        $this->context->setOutcome($this->lockAsReported($outcome));
        $this->recordFor(
            $attempt,
            ServerEvent::PasswordPolicyBindRefused,
            [EventContext::REASON => $state->value],
        );
    }

    /**
     * Reports a lockout a failed bind began.
     */
    public function locked(
        PasswordBindAttempt $attempt,
        PasswordPolicyOutcome $outcome,
    ): void {
        $this->context->setOutcome($this->lockAsReported($outcome));
        $this->recordFor(
            $attempt,
            ServerEvent::PasswordPolicyAccountLocked,
        );
    }

    /**
     * Reports a bind refused because the policy governing its entry cannot be used, naming that policy and why.
     */
    public function unreadable(
        string $name,
        Dn $dn,
        UnreadablePasswordPolicyException $cause,
    ): void {
        $this->eventLogger->record(
            ServerEvent::PasswordPolicyUnreadable,
            [
                EventContext::TARGET => [
                    EventContext::DN => $dn->toString(),
                    EventContext::POLICY_DN => $cause->getPolicyDn()->toString(),
                ],
            ],
            subject: [EventContext::USERNAME => $name],
            cause: $cause->getPrevious(),
        );
    }

    public function expired(
        PasswordBindAttempt $attempt,
        PasswordPolicyOutcome $outcome,
    ): void {
        $this->context->setOutcome($outcome);
        $this->recordFor(
            $attempt,
            ServerEvent::PasswordPolicyExpired,
        );
    }

    /**
     * Reports an accepted bind with the warnings it carries and any unlock or grace login it stored.
     */
    public function succeeded(
        PasswordBindAttempt $attempt,
        UserPasswordState $state,
        RecordedOutcome $recorded,
    ): void {
        $outcome = $recorded->outcome;

        // A grace login or unlock that was not stored is not reported as one.
        if (!$recorded->stored) {
            $outcome = $outcome->withoutGraceRemaining();
        }

        $this->context->setOutcome($outcome);
        $this->emitSuccessEvents(
            $attempt,
            $state,
            $outcome,
            $recorded->stored,
        );
    }

    private function emitSuccessEvents(
        PasswordBindAttempt $attempt,
        UserPasswordState $state,
        PasswordPolicyOutcome $outcome,
        bool $stored,
    ): void {
        if ($stored && $state->isLocked() && !$state->permanentlyLocked) {
            $this->recordFor(
                $attempt,
                ServerEvent::PasswordPolicyAccountUnlocked,
            );
        }
        if ($outcome->graceRemaining !== null) {
            $this->recordFor(
                $attempt,
                ServerEvent::PasswordPolicyGraceLogin,
            );
        }
        if ($outcome->errorCode === PwdPolicyError::CHANGE_AFTER_RESET) {
            $this->recordFor(
                $attempt,
                ServerEvent::PasswordPolicyMustChange,
            );
        }
    }

    /**
     * A refusal by the account's state reaches the response control without its reason unless reporting it.
     */
    private function lockAsReported(PasswordPolicyOutcome $outcome): PasswordPolicyOutcome
    {
        return $this->reportAccountLock
            ? $outcome
            : $outcome->withoutError();
    }

    /**
     * Records an event naming the bind's name as its subject and the bind's entry as its target.
     *
     * @param array<string, mixed> $context
     */
    private function recordFor(
        PasswordBindAttempt $attempt,
        ServerEvent $event,
        array $context = [],
    ): void {
        $this->eventLogger->record(
            $event,
            [EventContext::TARGET => [EventContext::DN => $attempt->dn->toString()]] + $context,
            subject: [EventContext::USERNAME => $attempt->name],
        );
    }
}
