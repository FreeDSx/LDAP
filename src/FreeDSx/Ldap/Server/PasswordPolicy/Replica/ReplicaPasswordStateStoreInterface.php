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

use DateTimeImmutable;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\OperationalChanges;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;

/**
 * Persists replica-observed password-policy bind state locally, keyed by each subject's lowercased entryUUID.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface ReplicaPasswordStateStoreInterface
{
    /**
     * The locally tracked state for a subject, or an empty state when none has been recorded.
     */
    public function load(string $uuid): ReplicaPasswordState;

    /**
     * Atomically read the subject's current local state, derive changes from it via $merge, and apply them under an
     * exclusive lock so concurrent binds cannot lose an update; a state-changing apply advances the forward watermark.
     *
     * @param ?DateTimeImmutable $version The entry's pwdChangedTime; state recorded under another is replaced and a
     *     write under an older one is dropped.
     * @param callable(ReplicaPasswordState): OperationalChanges $merge
     *
     * @return bool whether the attempt that committed ran $merge, as a reissued attempt may find the subject gone
     */
    public function atomicMutate(
        string $uuid,
        ?DateTimeImmutable $version,
        callable $merge,
    ): bool;

    /**
     * Subjects whose local state has advanced past the last forwarded watermark, oldest first, capped at $limit.
     *
     * @return list<ReplicaForwardState>
     */
    public function listUnforwarded(int $limit = 100): array;

    /**
     * Advance a subject's forwarded watermark to $sequence, dropping the state once the sync has applied the primary's entry past $acknowledged.
     *
     * @param ?PrimaryPosition $acknowledged Where the primary's journal stood after taking in the forward, or null when its entry will not reflect it.
     */
    public function markForwarded(
        string $uuid,
        int $sequence,
        ?PrimaryPosition $acknowledged,
    ): void;

    /**
     * Record how far the data sync has applied the primary's changes, dropping state the primary has acknowledged up to there.
     */
    public function recordSyncedThrough(PrimaryPosition $position): void;

    /**
     * Drop a subject's local state when the replicated $authoritative entry supersedes it.
     *
     * @param PasswordLockoutRules $lockout The entry's lockout rules, deciding when its lock lapses.
     */
    public function discardIfSuperseded(
        string $uuid,
        UserPasswordState $authoritative,
        PasswordLockoutRules $lockout = new PasswordLockoutRules(),
    ): void;
}
