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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindStrategy;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Backend\Write\Command\ComputeUpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\EntryUpdateCapture;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReason;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountState;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateChange;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordBindAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\RecordedOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use FreeDSx\Ldap\Server\Token\SystemToken;

/**
 * Evaluates and records every bind against the authoritative entry state (the primary / writable server).
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class EntryBindStrategy implements PasswordPolicyBindStrategyInterface
{
    public function __construct(
        private AccountStateEvaluator $accountStates,
        private WriteHandlerInterface $writes,
        private EventLogger $eventLogger = new EventLogger(null),
    ) {}

    public function accountState(PasswordBindAttempt $attempt): AccountState
    {
        return $this->accountStates->stateOf(
            $attempt->state,
            $attempt->policy,
        );
    }

    /**
     * A refused write leaves the bind answered by the decision already made, marked unstored, with the refusal logged.
     */
    public function record(
        PasswordBindAttempt $attempt,
        callable $decide,
    ): RecordedOutcome {
        $recorded = null;
        $found = AccountState::Active;
        $capture = AccountStateChange::capture();

        try {
            $this->writes->handle(
                new ComputeUpdateCommand(
                    $attempt->dn,
                    function (Entry $entry) use ($attempt, $decide, &$recorded, &$found): array {
                        // Another entry now at the DN is not the one the bind read, and keeps its own state.
                        if ($entry->getUuid() !== strtolower($attempt->uuid)) {
                            return [];
                        }

                        $state = UserPasswordState::fromEntry($entry);
                        $recorded = $decide($state);

                        // Read after the decision, a lock in force here was in force for the decision too.
                        $found = $this->accountStates->lockStateOf(
                            $state,
                            $attempt->policy,
                        );

                        return $recorded->changes->changes;
                    },
                ),
                WriteContext::bookkeeping(
                    new SystemToken(),
                    new ControlBag(),
                )->withUpdateCapture($capture),
            );
        } catch (OperationException $e) {
            $this->logUnrecorded(
                $attempt,
                $e,
            );

            return ($recorded ?? $decide($attempt->state))->unstored();
        }

        return $this->committed(
            $attempt,
            $decide,
            $recorded,
            $capture,
            $found,
        );
    }

    /**
     * The decision the committed attempt stored, carrying what it did to the lock, or a decision marked unstored.
     *
     * @param callable(UserPasswordState): RecordedOutcome $decide
     */
    private function committed(
        PasswordBindAttempt $attempt,
        callable $decide,
        ?RecordedOutcome $recorded,
        EntryUpdateCapture $capture,
        AccountState $found,
    ): RecordedOutcome {
        // Nothing is computed when the entry is gone or replaced, and the bind still gets its decision.
        if ($recorded === null) {
            return $decide($attempt->state)->unstored();
        }

        // A decision from an earlier attempt was rolled back with it when the committed attempt stored nothing.
        if (!$capture->isStored()) {
            return $recorded->unstored();
        }

        return $recorded->withAccountChange(AccountStateChange::fromCapture(
            $capture,
            AccountChangeReason::Failures,
            AccountChangeReason::forUnlockFrom($found),
        ));
    }

    /**
     * Logs a bind whose state the write refused, naming the bind's name and its entry.
     */
    private function logUnrecorded(
        PasswordBindAttempt $attempt,
        OperationException $refusal,
    ): void {
        $this->eventLogger->recordFailure(
            ServerEvent::PasswordPolicyStateNotRecorded,
            $refusal,
            [EventContext::TARGET => [EventContext::DN => $attempt->dn->toString()]],
            subject: [EventContext::USERNAME => $attempt->name],
        );
    }
}
