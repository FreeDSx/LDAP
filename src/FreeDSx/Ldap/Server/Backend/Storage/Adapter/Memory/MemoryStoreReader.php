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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Link\MemoryLinkProjector;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Support\DefaultHasChildrenTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkedValueLookupInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\Link\AskedLinks;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;

/**
 * Reads an in-memory store under one configuration's schema, which may be a reloaded one reading the entries kept.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class MemoryStoreReader implements
    ReadEntryInterface,
    ListEntryInterface,
    LinkedValueLookupInterface
{
    use DefaultHasChildrenTrait;

    public function __construct(
        private readonly InMemoryStorage $store,
        private readonly LinkedAttributes $linkedAttributes,
        private readonly MemoryEntryLister $lister,
        private readonly MemoryLinkProjector $linkProjector,
    ) {}

    public function find(
        Dn $dn,
        EntryProjection $projection = new EntryProjection(),
    ): ?Entry {
        $entries = $this->store->heldEntries();
        $entry = $entries[$dn->normalizedString()] ?? null;
        if ($entry === null) {
            return null;
        }
        $projected = $this->linkProjector->projectOn(
            $entry,
            $projection,
            $this->store->linksReadBy($this->linkedAttributes),
            $entries,
        );

        if ($projection->windows !== []) {
            return $this->linkProjector->sliced(
                $projected,
                $projection,
            );
        }

        // Copy on read when no projection already did so callers cannot mutate held entries in place.
        return $projected === $entry
            ? $entry->makeCopy()
            : $projected;
    }

    public function findByUuid(
        string $uuid,
        EntryProjection $projection = new EntryProjection(),
    ): ?Entry {
        $lcDn = $this->store->heldDnOf($uuid);

        return $lcDn === null
            ? null
            : $this->find(
                new Dn($lcDn),
                $projection,
            );
    }

    public function exists(Dn $dn): bool
    {
        return $this->store->exists($dn);
    }

    public function rootDnList(): array
    {
        return $this->lister->rootDnList($this->store->heldEntries());
    }

    public function list(StorageListOptions $options): EntryStream
    {
        return $this->lister->list(
            $options,
            $this->store->dataset($this->linkedAttributes),
        );
    }

    /**
     * Only reading the entries counts them, as memory filters each one as it is read.
     */
    public function countListed(StorageListOptions $options): ?int
    {
        return null;
    }

    public function countAhead(
        StorageListOptions $options,
        string $assertion,
    ): ?int {
        return null;
    }

    public function childDNs(array $parents): array
    {
        return $this->store->childDNs($parents);
    }

    public function entriesAt(
        array $targets,
        EntryProjection $projection = new EntryProjection(),
    ): array {
        $entries = [];

        foreach ($targets as $dn) {
            $entry = $this->find(
                $dn,
                $projection,
            );

            if ($entry !== null) {
                $entries[] = $entry;
            }
        }

        return $entries;
    }

    public function heldLinkValues(
        Dn $owner,
        string $attribute,
        AskedLinks $asked,
    ): array {
        return $this->store->linksReadBy($this->linkedAttributes)->heldLinkValues(
            $owner,
            $attribute,
            $asked,
            $this->store->heldEntries(),
        );
    }

    public function anyLinkValue(
        Dn $owner,
        string $attribute,
    ): ?string {
        return $this->store->linksReadBy($this->linkedAttributes)->anyLinkValue(
            $owner,
            $attribute,
            $this->store->heldEntries(),
        );
    }

    public function linkValues(
        Dn $owner,
        string $attribute,
    ): array {
        return $this->store->linksReadBy($this->linkedAttributes)->linkValues(
            $owner,
            $attribute,
            $this->store->heldEntries(),
        );
    }
}
