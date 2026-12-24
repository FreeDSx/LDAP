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
use FreeDSx\Ldap\Sync\Result\SyncEntryResult;
use FreeDSx\Ldap\Sync\Result\SyncIdSetResult;
use FreeDSx\Ldap\Sync\Session;

/**
 * Asks the replica to reload once the shared configuration it stores may hold sections it has not adopted.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SharedConfigReloadTrigger implements ChangeApplierInterface
{
    private bool $refreshChanged = false;

    public function __construct(
        private readonly ChangeApplierInterface $applier,
        private readonly ConfigSections $sections,
        private readonly ReloadRequesterInterface $reloads,
    ) {}

    public function beginRefresh(): void
    {
        $this->applier->beginRefresh();
        $this->refreshChanged = false;
    }

    public function apply(
        SyncEntryResult $result,
        Session $session,
    ): void {
        $this->applier->apply(
            $result,
            $session,
        );

        if ($this->changesSection($result)) {
            $this->changed($session);
        }
    }

    public function applyIdSet(
        SyncIdSetResult $result,
        Session $session,
    ): void {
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
     * The sweep may remove a section the provider no longer sends.
     */
    public function reconcile(): void
    {
        $this->applier->reconcile();
        $this->refreshChanged = true;
    }

    public function completeRefresh(): void
    {
        $this->applier->completeRefresh();

        if ($this->refreshChanged) {
            $this->reloads->request();
        }
        $this->refreshChanged = false;
    }

    /**
     * A refresh that will not finish is retried, and the one that completes asks for the reload.
     */
    public function linkHeldValues(): void
    {
        $this->applier->linkHeldValues();
    }

    /**
     * A refresh reloads once it completes, where a persisted change reloads as it arrives.
     */
    private function changed(Session $session): void
    {
        if (!$session->isRefreshComplete()) {
            $this->refreshChanged = true;

            return;
        }

        $this->reloads->request();
    }

    /**
     * A deleted entry is named only by its UUID and may have been a section.
     */
    private function changesSection(SyncEntryResult $result): bool
    {
        if ($result->isDelete()) {
            return true;
        }

        return !$result->isPresent()
            && $this->sections->isSectionEntry($result->getEntry()->getDn());
    }
}
