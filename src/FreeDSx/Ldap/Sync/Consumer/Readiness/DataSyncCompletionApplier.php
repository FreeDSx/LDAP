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

namespace FreeDSx\Ldap\Sync\Consumer\Readiness;

use FreeDSx\Ldap\Sync\Consumer\ChangeApplierInterface;
use FreeDSx\Ldap\Sync\Consumer\Schema\DataSyncSchema;
use FreeDSx\Ldap\Sync\Result\SyncEntryResult;
use FreeDSx\Ldap\Sync\Result\SyncIdSetResult;
use FreeDSx\Ldap\Sync\Session;

/**
 * Records the data sync as ready once a completed refresh has placed again every entry it moved aside.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class DataSyncCompletionApplier implements ChangeApplierInterface
{
    private bool $isRecordPending = false;

    public function __construct(
        private readonly ChangeApplierInterface $applier,
        private readonly DataSyncReadiness $readiness,
        private readonly DataSyncSchema $schema,
    ) {}

    public function beginRefresh(): void
    {
        $this->isRecordPending = false;
        $this->applier->beginRefresh();
    }

    public function apply(
        SyncEntryResult $result,
        Session $session,
    ): void {
        $this->applier->apply(
            $result,
            $session,
        );
    }

    public function applyIdSet(
        SyncIdSetResult $result,
        Session $session,
    ): void {
        $this->applier->applyIdSet(
            $result,
            $session,
        );
    }

    /**
     * A settle that throws leaves the record pending, as an entry moved aside is then still missing from its DN.
     */
    public function settle(): void
    {
        $this->applier->settle();

        if ($this->isRecordPending) {
            $this->readiness->record();
            $this->schema->completeRefresh();
            $this->isRecordPending = false;
        }
    }

    public function reconcile(): void
    {
        $this->applier->reconcile();
    }

    public function completeRefresh(): void
    {
        $this->applier->completeRefresh();
        $this->isRecordPending = true;
    }

    public function linkHeldValues(): void
    {
        $this->applier->linkHeldValues();
    }
}
