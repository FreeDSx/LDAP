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
use FreeDSx\Ldap\Exception\AnswerableExceptionInterface;
use FreeDSx\Ldap\Exception\UnreadablePasswordPolicyException;
use FreeDSx\Ldap\Server\Logging\BindRefusedReason;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountState;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordBindAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordPolicyOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\RecordedOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyContext;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Reports the password-policy outcome of a bind or an old-password check to the response control and the event log.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class BindOutcomeReporter
{
    public function __construct(
        private PasswordPolicyContext $context,
        private EventLogger $eventLogger,
        private AccountChangeReporter $accountChanges,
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
        $this->refusedFor(
            $attempt->dn,
            $attempt->subject(),
            $outcome,
            $state,
            ServerEvent::PasswordPolicyBindRefused,
        );
    }

    /**
     * Reports a bind refused by the state of an account no policy governs, naming that state.
     */
    public function ungovernedRefused(
        string $name,
        Dn $dn,
        PasswordPolicyOutcome $outcome,
        AccountState $state,
    ): void {
        $this->refusedFor(
            $dn,
            [EventContext::USERNAME => $name],
            $outcome,
            $state,
            ServerEvent::PasswordPolicyBindRefused,
        );
    }

    /**
     * Reports an old-password check refused by the state of an account no policy governs, naming that state.
     */
    public function ungovernedOldPasswordRefused(
        Dn $dn,
        TokenInterface $actor,
        PasswordPolicyOutcome $outcome,
        AccountState $state,
    ): void {
        $this->refusedFor(
            $dn,
            $actor,
            $outcome,
            $state,
            ServerEvent::PasswordPolicyChangeRejected,
        );
    }

    /**
     * Reports an old-password check its account's state refused, naming that state.
     */
    public function oldPasswordRefused(
        PasswordBindAttempt $attempt,
        PasswordPolicyOutcome $outcome,
        AccountState $state,
    ): void {
        $this->refusedFor(
            $attempt->dn,
            $attempt->subject(),
            $outcome,
            $state,
            ServerEvent::PasswordPolicyChangeRejected,
        );
    }

    /**
     * Reports a bind whose state the storage rolled back, naming the bind's name, its entry and the storage's failure.
     */
    public function unrecorded(
        PasswordBindAttempt $attempt,
        AnswerableExceptionInterface $failure,
    ): void {
        $this->eventLogger->record(
            ServerEvent::PasswordPolicyStateNotRecorded,
            [
                EventContext::TARGET => [EventContext::DN => $attempt->dn->toString()],
                EventContext::RESULT_CODE => $failure->getCode(),
                EventContext::REASON => $failure->getDiagnostic(),
            ],
            subject: $attempt->subject(),
            cause: $failure,
        );
    }

    /**
     * Reports a lockout a failed bind began to the response control.
     */
    public function locked(PasswordPolicyOutcome $outcome): void
    {
        $this->context->setOutcome($this->lockAsReported($outcome));
    }

    /**
     * Reports the lockout or unlock a bind or old-password check stored, naming who made it.
     */
    public function changed(
        PasswordBindAttempt $attempt,
        RecordedOutcome $recorded,
    ): void {
        if ($recorded->accountChange === null) {
            return;
        }

        $this->accountChanges->report(
            $recorded->accountChange,
            $attempt->dn,
            $attempt->subject(),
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
            ServerEvent::PasswordPolicyBindRefused,
            [EventContext::REASON => BindRefusedReason::Expired->value],
        );
    }

    /**
     * Reports an accepted bind with the warnings it carries and any grace login it stored.
     */
    public function succeeded(
        PasswordBindAttempt $attempt,
        RecordedOutcome $recorded,
    ): void {
        $outcome = $recorded->outcome;

        // A grace login that was not stored is not reported as one.
        if (!$recorded->stored) {
            $outcome = $outcome->withoutGraceRemaining();
        }

        $this->context->setOutcome($outcome);
        $this->emitSuccessEvents(
            $attempt,
            $outcome,
        );
    }

    private function emitSuccessEvents(
        PasswordBindAttempt $attempt,
        PasswordPolicyOutcome $outcome,
    ): void {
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
     * @param TokenInterface|array<string, string> $subject
     */
    private function refusedFor(
        Dn $dn,
        TokenInterface|array $subject,
        PasswordPolicyOutcome $outcome,
        AccountState $state,
        ServerEvent $event,
    ): void {
        $this->context->setOutcome($this->lockAsReported($outcome));
        $this->eventLogger->record(
            $event,
            [
                EventContext::TARGET => [EventContext::DN => $dn->toString()],
                EventContext::REASON => BindRefusedReason::forState($state)?->value,
            ],
            subject: $subject,
        );
    }

    /**
     * Records an event naming who made the attempt as its subject and the attempt's entry as its target.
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
            subject: $attempt->subject(),
        );
    }
}
