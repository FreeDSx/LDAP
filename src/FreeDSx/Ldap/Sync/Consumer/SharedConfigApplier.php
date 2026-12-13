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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OutsideSharedConfigurationException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Derived\DerivedAttributeTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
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

        $this->transaction->atomic(function () use ($entry, $uuid): void {
            $this->place(
                $uuid,
                $entry,
            );
        });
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
            projection: self::uuidOnly(),
        );

        foreach ($this->lister->list($options)->entries() as $entry) {
            $uuid = $entry->getUuid();

            if ($uuid === null || !isset($this->announced[strtolower($uuid)])) {
                $stale[] = $entry->getDn()->normalize();
            }
        }

        $this->writer->removeAll($stale);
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

        if ($held !== null && !$held->equals($entry->getDn())) {
            $this->removeHeldCopy($held);
        }

        $this->writer->store($entry);
    }

    /**
     * @throws OutsideSharedConfigurationException when the copy lies outside cn=shared
     */
    private function removeHeldCopy(Dn $held): void
    {
        if (!ConfigDn::Shared->contains($held)) {
            throw new OutsideSharedConfigurationException($held);
        }

        $this->writer->remove($held);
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

        $this->writer->removeAll($removed);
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

    private static function uuidOnly(): EntryProjection
    {
        return new EntryProjection(
            [strtolower(AttributeTypeOid::NAME_ENTRY_UUID)],
            linkCap: 0,
        );
    }
}
