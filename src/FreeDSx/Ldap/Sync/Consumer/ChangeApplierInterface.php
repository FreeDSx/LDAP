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

use FreeDSx\Ldap\Exception\UnresolvedReplicaMovesException;
use FreeDSx\Ldap\Sync\Result\SyncEntryResult;
use FreeDSx\Ldap\Sync\Result\SyncIdSetResult;
use FreeDSx\Ldap\Sync\Session;

/**
 * Applies sync results from an upstream provider to a local replica.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface ChangeApplierInterface
{
    /**
     * Reset present-set tracking at the start of a new sync's refresh phase.
     */
    public function beginRefresh(): void;

    /**
     * Apply one sync result: add and modify are upserts, delete is a removal.
     *
     * During the refresh phase the entry's DN is recorded so {@see self::reconcile()} can find local entries the
     * upstream no longer has.
     *
     * @throws UnresolvedReplicaMovesException when an entry in the way cannot be moved aside
     */
    public function apply(
        SyncEntryResult $result,
        Session $session,
    ): void;

    /**
     * Apply one bulk UUID set: a delete set removes each entry, a present set marks them seen for reconciliation.
     */
    public function applyIdSet(
        SyncIdSetResult $result,
        Session $session,
    ): void;

    /**
     * Check on the entries moved aside for others, before a sync point is checkpointed.
     *
     * @throws UnresolvedReplicaMovesException when an entry moved aside is still unplaced at a second sync point
     */
    public function settle(): void;

    /**
     * Delete the local entries a present phase did not announce, after moving back announced entries found elsewhere.
     *
     * @throws UnresolvedReplicaMovesException when an entry cannot be moved back to where it was announced
     */
    public function reconcile(): void;

    /**
     * Link the values held back during the refresh, once its entries are placed and reconciled.
     */
    public function completeRefresh(): void;

    /**
     * Link the values held back during a refresh that will not finish, leaving its stale entries in place.
     */
    public function linkHeldValues(): void;
}
