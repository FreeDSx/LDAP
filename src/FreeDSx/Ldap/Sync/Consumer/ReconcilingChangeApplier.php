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

namespace FreeDSx\Ldap\Sync\Consumer;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Logging\ExceptionLogging;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ReplicaPasswordStateStoreInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use FreeDSx\Ldap\Sync\Result\SyncEntryResult;
use FreeDSx\Ldap\Sync\Result\SyncIdSetResult;
use FreeDSx\Ldap\Sync\Session;
use Psr\Log\LoggerInterface;

/**
 * Wraps an applier to drop a subject's replica-local password-policy state once the primary's authoritative entry
 * supersedes it, so the entry becomes the single source of truth.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ReconcilingChangeApplier implements ChangeApplierInterface
{
    public function __construct(
        private ChangeApplierInterface $baseApplier,
        private ReplicaPasswordStateStoreInterface $passwordStateStore,
        private PasswordPolicyResolver $policyResolver,
        private ?LoggerInterface $logger = null,
    ) {}

    public function beginRefresh(): void
    {
        $this->baseApplier->beginRefresh();
    }

    /**
     * The entry is written before any local state is dropped, and that order must hold: a bind reading no local state
     * concludes the entry it superseded is already durable, and re-reads the entry rather than allowing.
     */
    public function apply(
        SyncEntryResult $result,
        Session $session,
    ): void {
        $this->baseApplier->apply(
            $result,
            $session,
        );

        // A present marker changes nothing, and a removed entry already took its state with it.
        if ($result->isPresent() || $result->isDelete()) {
            return;
        }

        $entry = $result->getEntry();
        $authoritative = UserPasswordState::fromEntry($entry);

        $this->passwordStateStore->discardIfSuperseded(
            $result->getDecodedEntryUuid(),
            $authoritative,
            $this->lockoutRulesFor(
                $entry,
                $authoritative,
            ),
        );
    }

    public function applyIdSet(
        SyncIdSetResult $result,
        Session $session,
    ): void {
        $this->baseApplier->applyIdSet(
            $result,
            $session,
        );
    }

    public function reconcile(): void
    {
        $this->baseApplier->reconcile();
    }

    public function completeRefresh(): void
    {
        $this->baseApplier->completeRefresh();
    }

    public function linkHeldValues(): void
    {
        $this->baseApplier->linkHeldValues();
    }

    public function settle(): void
    {
        $this->baseApplier->settle();
    }

    /**
     * The rules deciding when the entry's lock lapses, resolved only when the entry holds a timed lock.
     */
    private function lockoutRulesFor(
        Entry $entry,
        UserPasswordState $authoritative,
    ): PasswordLockoutRules {
        if ($authoritative->lockout->lockedAt === null) {
            return new PasswordLockoutRules();
        }

        try {
            return $this->policyResolver->resolveFor($entry)->lockout
                ?? new PasswordLockoutRules();
        } catch (OperationException $e) {
            // An unreadable policy must not stall replication; its lock is then judged as never lapsing.
            $this->logger?->warning(
                'The password policy of a replicated entry could not be read; its lock is treated as never lapsing.',
                ExceptionLogging::makeLogContext($e) + ['dn' => $entry->getDn()->toString()],
            );

            return new PasswordLockoutRules();
        }
    }
}
