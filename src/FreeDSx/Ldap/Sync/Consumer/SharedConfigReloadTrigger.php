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

use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSections;
use FreeDSx\Ldap\Server\Configuration\ReloadRequesterInterface;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\SharedSyncState;
use FreeDSx\Ldap\Sync\Result\SyncEntryResult;
use FreeDSx\Ldap\Sync\Result\SyncIdSetResult;
use FreeDSx\Ldap\Sync\Session;

/**
 * Records whether the stored shared configuration is complete and asks for a reload once it may hold something new.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SharedConfigReloadTrigger implements ChangeApplierInterface
{
    private bool $isCopyPartial = false;

    public function __construct(
        private readonly ChangeApplierInterface $applier,
        private readonly ConfigSections $sections,
        private readonly ReloadRequesterInterface $reloads,
        private readonly SharedSyncState $state,
    ) {}

    /**
     * A copy an earlier refresh left partial stays so until one completes.
     */
    public function beginRefresh(): void
    {
        $this->applier->beginRefresh();
        $this->isCopyPartial = !$this->state->isComplete();
    }

    public function apply(
        SyncEntryResult $result,
        Session $session,
    ): void {
        if (!$result->isPresent()) {
            $this->changing($session);
        }

        $this->applier->apply(
            $result,
            $session,
        );

        if ($this->changesSettings($result)) {
            $this->changed($session);
        }
    }

    public function applyIdSet(
        SyncIdSetResult $result,
        Session $session,
    ): void {
        if ($result->isDeleted()) {
            $this->changing($session);
        }

        $this->applier->applyIdSet(
            $result,
            $session,
        );

        if ($result->isDeleted()) {
            $this->changed($session);
        }
    }

    public function settle(): void
    {
        $this->applier->settle();
    }

    /**
     * The sweep may remove an entry the provider no longer sends.
     */
    public function reconcile(): void
    {
        $this->markPartial();
        $this->applier->reconcile();
    }

    /**
     * The copy is recorded as complete first because a reload is refused on a partial one.
     */
    public function completeRefresh(): void
    {
        $this->applier->completeRefresh();

        if (!$this->isCopyPartial) {
            return;
        }

        $this->state->markComplete();
        $this->isCopyPartial = false;
        $this->reloads->request();
    }

    /**
     * A refresh that will not finish is retried, and the one that completes asks for the reload.
     */
    public function linkHeldValues(): void
    {
        $this->applier->linkHeldValues();
    }

    private function changing(Session $session): void
    {
        if (!$session->isRefreshComplete()) {
            $this->markPartial();
        }
    }

    private function markPartial(): void
    {
        if ($this->isCopyPartial) {
            return;
        }

        $this->state->markPartial();
        $this->isCopyPartial = true;
    }

    private function changed(Session $session): void
    {
        if ($session->isRefreshComplete()) {
            $this->reloads->request();
        }
    }

    /**
     * A deleted entry is named only by its UUID and may have held settings.
     */
    private function changesSettings(SyncEntryResult $result): bool
    {
        if ($result->isDelete()) {
            return true;
        }

        return !$result->isPresent()
            && $this->sections->holdSettingsAt($result->getEntry()->getDn());
    }
}
