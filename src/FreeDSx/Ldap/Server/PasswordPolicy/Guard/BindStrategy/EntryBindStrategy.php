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
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountState;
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
        $capture = new EntryUpdateCapture();

        try {
            $this->writes->handle(
                new ComputeUpdateCommand(
                    $attempt->dn,
                    function (Entry $entry) use ($decide, &$recorded): array {
                        $recorded = $decide(UserPasswordState::fromEntry($entry));

                        return $recorded->changes->changes;
                    },
                ),
                WriteContext::bookkeeping(
                    new SystemToken(),
                    new ControlBag(),
                )->withUpdateCapture($capture),
            );
        } catch (OperationException $e) {
            $this->eventLogger->recordFailure(
                ServerEvent::PasswordPolicyStateNotRecorded,
                $e,
                [EventContext::TARGET => [EventContext::DN => $attempt->dn->toString()]],
                subject: [EventContext::USERNAME => $attempt->name],
            );

            return ($recorded ?? $decide($attempt->state))->unstored();
        }

        // Nothing is computed when the entry is gone, and the bind still gets its decision.
        if ($recorded === null) {
            return $decide($attempt->state)->unstored();
        }

        // A decision from an earlier attempt was rolled back with it when the committed attempt stored nothing.
        return $capture->isStored()
            ? $recorded
            : $recorded->unstored();
    }
}
