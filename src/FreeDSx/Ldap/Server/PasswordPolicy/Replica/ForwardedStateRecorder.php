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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Replica;

use Closure;
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\ForwardPasswordPolicyStateRequest;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeAccess;
use FreeDSx\Ldap\Server\Backend\Write\Command\ComputeUpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\EntryUpdateCapture;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReason;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountState;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateChange;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ExpirationState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\LockoutState;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use FreeDSx\Ldap\Server\Token\SystemToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Merges a replica's forwarded state into its entry under the entry's lock, logging the lockout or unlock it stores.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ForwardedStateRecorder
{
    public function __construct(
        private WriteHandlerInterface $writes,
        private ForwardedStateMerger $merger,
        private AccessControlInterface $accessControl,
        private AccountStateEvaluator $accountStates,
        private AccountChangeReporter $accountChanges,
    ) {}

    /**
     * The write stays a system write, as these attributes are NO-USER-MODIFICATION, with each change it makes authorized.
     *
     * @return bool whether the forward reached the entry it names, which another entry taking its DN prevents
     * @throws OperationException
     */
    public function record(
        Entry $target,
        PasswordPolicy $policy,
        ForwardPasswordPolicyStateRequest $forward,
        TokenInterface $token,
    ): bool {
        $found = AccountState::Active;
        $merged = false;
        $capture = $this->accountChanges->capture();

        $this->writes->handle(
            new ComputeUpdateCommand(
                $target->getDn(),
                $this->mergeFor(
                    $policy,
                    $forward,
                    $token,
                    $found,
                    $merged,
                ),
            ),
            WriteContext::bookkeeping(
                new SystemToken(),
                new ControlBag(),
            )->withUpdateCapture($capture),
        );

        $this->reportStored(
            $capture,
            $found,
            $target->getDn(),
            $token,
        );

        return $merged;
    }

    /**
     * The compute step merging the forward into the entry as found under its lock, noting the lock state it found.
     *
     * @return Closure(Entry): list<Change>
     */
    private function mergeFor(
        PasswordPolicy $policy,
        ForwardPasswordPolicyStateRequest $forward,
        TokenInterface $token,
        AccountState &$found,
        bool &$merged,
    ): Closure {
        return function (Entry $entry) use ($policy, $forward, $token, &$found, &$merged): array {
            // The UUID is re-checked as the DN could have been re-occupied between the resolve and the lock.
            $merged = self::isSameEntry(
                $entry,
                $forward->getEntryUuid(),
            );

            if (!$merged) {
                return [];
            }

            $state = UserPasswordState::fromEntry($entry);
            $changes = $this->merger->merge(
                $state,
                $policy,
                self::observedState($forward),
            )->changes;

            // Read after the merge, a lock in force here was in force for the merge too.
            $found = $this->accountStates->lockStateOf(
                $state,
                $policy,
            );

            $this->authorizeChanges(
                $token,
                $entry->getDn(),
                $changes,
            );

            return $changes;
        };
    }

    /**
     * Logs the lockout or unlock the merge stored, naming the forwarding identity as its subject.
     */
    private function reportStored(
        ?EntryUpdateCapture $capture,
        AccountState $found,
        Dn $account,
        TokenInterface $token,
    ): void {
        $change = $capture === null
            ? null
            : AccountStateChange::fromCapture(
                $capture,
                AccountChangeReason::Failures,
                AccountChangeReason::forUnlockFrom($found),
            );

        if ($change === null) {
            return;
        }

        $this->accountChanges->report(
            $change,
            $account,
            $token,
        );
    }

    /**
     * @param Change[] $changes
     * @throws OperationException
     */
    private function authorizeChanges(
        TokenInterface $token,
        Dn $dn,
        array $changes,
    ): void {
        foreach ($changes as $change) {
            $this->accessControl->authorizeAttribute(
                $token,
                $dn,
                $change->getAttribute()->getName(),
                AttributeAccess::Modify,
            );
        }
    }

    /**
     * What the replica observed, under the password its pwdChangedTime names.
     */
    private static function observedState(ForwardPasswordPolicyStateRequest $forward): UserPasswordState
    {
        return new UserPasswordState(
            lockout: new LockoutState(failureTimes: $forward->getFailureTimes()),
            expiration: new ExpirationState(
                changedAt: $forward->getPasswordVersion(),
                graceUseTimes: $forward->getGraceUseTimes(),
                lastSuccess: $forward->getLastSuccess(),
            ),
        );
    }

    private static function isSameEntry(
        Entry $entry,
        string $uuid,
    ): bool {
        $current = $entry->getUuid();

        return $current !== null && $current === strtolower($uuid);
    }
}
