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

use Closure;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OutsideSharedConfigurationException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\DeferredLinksInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Derived\DerivedAttributeTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaFingerprintRecorder;
use FreeDSx\Ldap\Sync\Result\SyncEntryResult;
use FreeDSx\Ldap\Sync\Result\SyncIdSetResult;
use FreeDSx\Ldap\Sync\Session;

use function strtolower;

/**
 * Applies the shared configuration a node syncs to its own storage, holding nothing outside cn=shared.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SharedConfigApplier implements ChangeApplierInterface
{
    use DerivedAttributeTrait;

    /**
     * @var array<string, true> The lower-cased UUIDs the current refresh announced.
     */
    private array $announced = [];

    public function __construct(
        private readonly ListEntryInterface $lister,
        private readonly WriteEntryInterface $writer,
        private readonly ReadEntryInterface $reader,
        private readonly TransactionalWriteInterface $transaction,
        private readonly DeferredLinksInterface $links,
        private readonly SchemaFingerprintRecorder $schema,
    ) {}

    public function beginRefresh(): void
    {
        $this->announced = [];
    }

    public function apply(
        SyncEntryResult $result,
        Session $session,
    ): void {
        $uuid = $result->getDecodedEntryUuid();

        if ($result->isDelete()) {
            $this->removeByUuids([$uuid]);

            return;
        }

        $dn = $result->getEntry()->getDn();

        if (!ConfigDn::Shared->contains($dn)) {
            throw new OutsideSharedConfigurationException($dn);
        }
        if (!$session->isRefreshComplete()) {
            $this->announced[strtolower($uuid)] = true;
        }
        if ($result->isPresent()) {
            return;
        }

        $entry = self::withoutDerivedAttributes($result->getEntry())->makeCopy();
        $entry->set(
            AttributeTypeOid::NAME_ENTRY_UUID,
            $uuid,
        );

        $this->change(
            [$entry->getDn()],
            fn() => $this->place(
                $uuid,
                $entry,
            ),
        );
    }

    public function applyIdSet(
        SyncIdSetResult $result,
        Session $session,
    ): void {
        $uuids = $result->getDecodedEntryUuids();

        if ($result->isDeleted()) {
            $this->removeByUuids($uuids);

            return;
        }
        if ($session->isRefreshComplete()) {
            return;
        }

        foreach ($uuids as $uuid) {
            $this->announced[strtolower($uuid)] = true;
        }
    }

    public function settle(): void {}

    public function reconcile(): void
    {
        $stale = [];
        $options = StorageListOptions::matchAll(
            ConfigDn::Shared->dn(),
            subtree: true,
            projection: EntryProjection::uuidOnly(),
        );

        foreach ($this->lister->list($options)->entries() as $entry) {
            $uuid = $entry->getUuid();

            if ($uuid === null || !isset($this->announced[strtolower($uuid)])) {
                $stale[] = $entry->getDn()->normalize();
            }
        }

        $this->removeParkingLinks($stale);
        $this->announced = [];
    }

    public function completeRefresh(): void {}

    public function linkHeldValues(): void {}

    /**
     * Places the entry by DN, as nothing in cn=shared is renamed, replacing a copy at another DN or under another UUID.
     *
     * @throws OutsideSharedConfigurationException when an entry outside cn=shared holds the UUID
     */
    private function place(
        string $uuid,
        Entry $entry,
    ): void {
        $held = $this->dnHolding($uuid);

        if ($held === null || !$held->equals($entry->getDn())) {
            $this->clearWayFor(
                $entry->getDn(),
                $held,
            );
        }

        $this->writer->store($entry);
    }

    /**
     * Storing the entry then replaces whatever its DN holds under another UUID, whose links are parked to follow it.
     *
     * @throws OutsideSharedConfigurationException when the held copy lies outside cn=shared
     */
    private function clearWayFor(
        Dn $dn,
        ?Dn $held,
    ): void {
        if ($held !== null) {
            $this->removeHeldCopy($held);
        }

        $this->links->parkLinksTo($dn);
    }

    /**
     * @throws OutsideSharedConfigurationException when the copy lies outside cn=shared
     */
    private function removeHeldCopy(Dn $held): void
    {
        if (!ConfigDn::Shared->contains($held)) {
            throw new OutsideSharedConfigurationException($held);
        }

        $this->removeParkingLinks([$held]);
    }

    /**
     * @param string[] $uuids
     */
    private function removeByUuids(array $uuids): void
    {
        $removed = [];

        foreach ($uuids as $uuid) {
            $dn = $this->dnHolding($uuid);

            if ($dn !== null && ConfigDn::Shared->contains($dn)) {
                $removed[] = $dn;
            }
        }

        $this->removeParkingLinks($removed);
    }

    /**
     * Parks the links to each entry, as the data sync may already have delivered those meant for its successor.
     *
     * @param list<Dn> $removed
     */
    private function removeParkingLinks(array $removed): void
    {
        if ($removed === []) {
            return;
        }

        $this->change(
            $removed,
            function () use ($removed): void {
                foreach ($removed as $dn) {
                    $this->links->parkLinksTo($dn);
                }

                $this->writer->removeAll($removed);
            },
        );
    }

    /**
     * @param list<Dn> $targets
     * @param Closure(): void $change
     */
    private function change(
        array $targets,
        Closure $change,
    ): void {
        $this->transaction->atomic(function () use ($targets, $change): void {
            $this->schema->around(
                $targets,
                $change,
            );
        });
    }

    private function dnHolding(string $uuid): ?Dn
    {
        return $this->reader
            ->findByUuid(
                $uuid,
                new EntryProjection(
                    [],
                    linkCap: 0,
                ),
            )
            ?->getDn()
            ->normalize();
    }
}
