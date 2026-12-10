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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\MissingEntryUuidException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Support\ArrayEntryStorageTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Support\SortKeyComparator;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Support\SubtreeRename;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkedValueLookupInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\TransactionListener\TransactionListenerInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\TransactionListener\TransactionListenerList;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\TransactionListener\TransactionListenersInterface;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\Link\AskedLinks;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\DnTooLongException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\EntryAlreadyExistsException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\EntryUuidTakenException;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use Throwable;

/**
 * Array-backed storage; safe under Swoole or as a pre-seeded read-only fixture under PCNTL (child writes are not shared).
 *
 * @internal built from InMemoryStorageConfig via DatabaseConfig
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class InMemoryStorage implements
    ReadEntryInterface,
    ListEntryInterface,
    WriteEntryInterface,
    TransactionalWriteInterface,
    TransactionListenersInterface,
    LinkedValueLookupInterface
{
    use ArrayEntryStorageTrait;

    /**
     * @var array<string, Entry> keyed by normalised DN string
     */
    private array $entries = [];

    /**
     * Assigned rather than derived from the DN, so a resumed walk is not disturbed by a rename.
     *
     * @var array<string, int> entry key, keyed by normalised DN string
     */
    private array $keys = [];

    private int $nextKey = 1;

    /**
     * @var array<string, string> normalised DN string, keyed by lowercased entryUUID
     */
    private array $dnsByUuid = [];

    /**
     * Held only for a parent with at least one child, so one level is read without scanning every entry.
     *
     * @var array<string, array<string, true>> child normalised DN strings, keyed by their parent's
     */
    private array $childrenOf = [];

    private int $atomicDepth = 0;

    private readonly TransactionListenerList $listeners;

    /**
     * @param Entry[] $entries pre-populated into the store
     */
    public function __construct(
        array $entries = [],
        SortKeyComparator $sortKeyComparator = new SortKeyComparator(),
        LinkedAttributes $linkedAttributes = new LinkedAttributes(new Schema()),
    ) {
        $this->sortKeyComparator = $sortKeyComparator;
        $this->linkedAttributes = $linkedAttributes;
        $this->listeners = new TransactionListenerList();

        foreach ($entries as $entry) {
            $this->store($entry);
        }
    }

    public function find(
        Dn $dn,
        EntryProjection $projection = new EntryProjection(),
    ): ?Entry {
        $entry = $this->entries[$dn->normalizedString()] ?? null;
        if ($entry === null) {
            return null;
        }
        $entry = $this->withBacklinksOn(
            $entry,
            $projection,
            $this->entries,
        );

        return $projection->windows === []
            ? $entry
            : $this->sliced($entry, $projection);
    }

    public function findByUuid(
        string $uuid,
        EntryProjection $projection = new EntryProjection(),
    ): ?Entry {
        $lcDn = $this->dnsByUuid[strtolower($uuid)] ?? null;

        return $lcDn === null
            ? null
            : $this->find(
                new Dn($lcDn),
                $projection,
            );
    }

    public function exists(Dn $dn): bool
    {
        return isset($this->entries[$dn->normalizedString()]);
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

    public function list(StorageListOptions $options): EntryStream
    {
        return $this->listFromArray(
            $options,
            $this->entries,
            $this->keys,
            $this->childrenOf,
        );
    }

    public function entriesAt(
        array $dns,
        EntryProjection $projection = new EntryProjection(),
    ): array {
        $entries = [];

        foreach ($dns as $dn) {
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

    public function childDns(array $parents): array
    {
        $children = [];

        foreach ($parents as $parent) {
            foreach (array_keys($this->childrenOf[$parent] ?? []) as $child) {
                $children[] = (string) $child;
            }
        }

        return $children;
    }

    public function insert(Entry $entry): void
    {
        $lcDn = $entry->getDn()->normalizedString();

        if (isset($this->entries[$lcDn])) {
            throw new EntryAlreadyExistsException(
                sprintf('Entry already exists: %s', $lcDn),
            );
        }

        $this->store($entry);
    }

    /**
     * A different entry at the DN is replaced rather than rewritten, so it gets a new key and keeps none of its links.
     *
     * @throws MissingEntryUuidException when the entry carries no entryUUID, as the database adapters' column requires
     * @throws EntryUuidTakenException when an entry at another DN holds the entryUUID
     * @throws OperationException when a linked value carries a uid longer than a store keeps
     */
    public function store(
        Entry $entry,
        bool $rebuildIndexes = false,
        LinkDelta $links = new LinkDelta(),
    ): void {
        $uuid = $entry->getUuidOrFail();
        $lcDn = $entry->getDn()->normalizedString();
        $holder = $this->dnsByUuid[$uuid] ?? $lcDn;

        if ($holder !== $lcDn) {
            throw new EntryUuidTakenException(
                sprintf('Another entry already holds the entryUUID of: %s', $lcDn),
            );
        }
        $this->assertLinksStorable(
            $entry,
            $links,
        );

        if (($this->entries[$lcDn] ?? null)?->getUuid() !== $uuid) {
            $this->remove($entry->getDn());
        }
        $parent = self::parentOf($lcDn);
        if ($parent !== null) {
            $this->childrenOf[$parent][$lcDn] = true;
        }

        $this->keys[$lcDn] ??= $this->nextKey++;
        $stored = $this->withLinks(
            $entry,
            $links,
            $this->entries[$lcDn] ?? null,
        );
        // Held entries keep a packed attribute list and none of the change records their writes left behind.
        $this->entries[$lcDn] = Entry::raw(
            $stored->getDn(),
            array_values($stored->getAttributes()),
        );
        $this->dnsByUuid[$uuid] = $lcDn;
    }

    /**
     * @throws EntryAlreadyExistsException when the new DN, or one a descendant moves to, is already taken
     * @throws DnTooLongException when a renamed entry exceeds the maximum supported DN length
     */
    public function renameSubtree(
        Dn $from,
        Dn $to,
    ): void {
        $base = $this->find($from);
        if ($base === null) {
            return;
        }

        $rename = new SubtreeRename(
            $from,
            $to,
            $base->getDn()->toString(),
        );

        if ($this->exists($to) || $this->descendantLandsOnAnother($rename)) {
            throw new EntryAlreadyExistsException(sprintf(
                'Entry already exists: %s',
                $to->normalizedString(),
            ));
        }

        $this->assertRenamedSubtreeFits($rename);

        $this->entries = $rename->applyTo(
            $this->entries,
            static fn(Entry $entry): Entry => Entry::raw(
                $rename->storedFor($entry->getDn()),
                $entry->getAttributes(),
            ),
        );

        // Re-keyed the same way and in the same order, so a walk in progress keeps both its position and its ordering.
        $this->keys = $rename->applyTo(
            $this->keys,
            static fn(int $key): int => $key,
        );

        // A rename keeps every entry's identity, so only where each one lives changes.
        $this->childrenOf = [];
        foreach ($this->entries as $lcDn => $entry) {
            $this->dnsByUuid[$entry->getUuidOrFail()] = $lcDn;
            $parent = self::parentOf($lcDn);
            if ($parent !== null) {
                $this->childrenOf[$parent][$lcDn] = true;
            }
        }
    }

    public function remove(Dn $dn): void
    {
        $lcDn = $dn->normalizedString();
        $uuid = ($this->entries[$lcDn] ?? null)?->getUuid();

        if ($uuid !== null) {
            unset($this->dnsByUuid[$uuid]);
        }
        unset($this->entries[$lcDn], $this->keys[$lcDn]);
        $this->forgetChild($lcDn);
    }

    public function removeAll(array $dns): int
    {
        $removed = 0;

        foreach ($dns as $dn) {
            $removed += isset($this->entries[$dn->normalizedString()]) ? 1 : 0;
            $this->remove($dn);
        }

        return $removed;
    }

    /**
     * Makes and restores copies for failures since in-memory mutates in place.
     */
    public function atomic(callable $operation): mixed
    {
        // Only the outermost call snapshots...
        if ($this->atomicDepth > 0) {
            $this->atomicDepth++;

            try {
                return $operation();
            } finally {
                $this->atomicDepth--;
            }
        }

        $entries = array_map(
            static fn(Entry $entry): Entry => $entry->makeCopy(),
            $this->entries,
        );
        $keys = $this->keys;
        $nextKey = $this->nextKey;
        $dnsByUuid = $this->dnsByUuid;
        $childrenOf = $this->childrenOf;
        $this->atomicDepth = 1;

        try {
            $produced = $operation();
            $this->listeners->beforeCommit();
        } catch (Throwable $e) {
            $this->entries = $entries;
            $this->keys = $keys;
            $this->nextKey = $nextKey;
            $this->dnsByUuid = $dnsByUuid;
            $this->childrenOf = $childrenOf;
            $this->atomicDepth = 0;
            $this->listeners->afterRollback();

            throw $e;
        } finally {
            $this->atomicDepth = 0;
        }
        $this->listeners->afterCommit();

        return $produced;
    }

    public function listen(
        object $key,
        TransactionListenerInterface $listener,
    ): bool {
        if ($this->atomicDepth === 0) {
            return false;
        }
        $this->listeners->add(
            $key,
            $listener,
        );

        return true;
    }

    public function rootDnList(): array
    {
        return $this->rootDnListFromArray($this->entries);
    }

    /**
     * Which of the asked values the entry holds, matched by the entry each names and the uid it carries.
     */
    public function heldLinkValues(
        Dn $owner,
        string $attribute,
        AskedLinks $asked,
    ): array {
        $found = [];
        $heldValues = $this->linkValues(
            $owner,
            $attribute,
        );

        foreach ($heldValues as $held) {
            $target = $this->linkedAttributes->targetOf(
                $attribute,
                $held,
            );
            $value = $asked->valueOf(
                $target->lcDn,
                $target->uid,
            );

            if ($value !== null) {
                $found[] = $value;
            }
        }

        return $found;
    }

    public function anyLinkValue(
        Dn $owner,
        string $attribute,
    ): ?string {
        return $this->linkValues(
            $owner,
            $attribute,
        )[0] ?? null;
    }

    public function linkValues(
        Dn $owner,
        string $attribute,
    ): array {
        $reversed = $this->linkedAttributes->linkedBy($attribute);

        if ($reversed !== null) {
            return $this->namingEntries(
                $owner,
                $reversed,
            );
        }

        return array_values($this->find($owner)
            ?->get($attribute, true)
            ?->getValues() ?? []);
    }

    /**
     * Whether an entry below the renamed base would land on one the rename does not carry, as a unique key refuses in SQL.
     */
    private function descendantLandsOnAnother(SubtreeRename $rename): bool
    {
        // Every entry the rename carries is checked, including one whose parent is not stored.
        foreach (array_keys($this->entries) as $lcDn) {
            $lcDn = (string) $lcDn;

            if ($rename->covers(Dn::fromCanonical($lcDn)) && isset($this->entries[$rename->canonicalFor($lcDn)])) {
                return true;
            }
        }

        return false;
    }

    /**
     * @throws DnTooLongException when a renamed entry exceeds the maximum supported DN length
     */
    private function assertRenamedSubtreeFits(SubtreeRename $rename): void
    {
        foreach ($this->entries as $lcDn => $entry) {
            $lcDn = (string) $lcDn;

            if (!$rename->covers(Dn::fromCanonical($lcDn))) {
                continue;
            }

            $newCanonical = $rename->canonicalFor($lcDn);
            $newStored = $rename->storedFor($entry->getDn())->toString();

            if (strlen($newCanonical) > Dn::MAX_LENGTH || strlen($newStored) > Dn::MAX_LENGTH) {
                throw new DnTooLongException(sprintf(
                    'The resulting DN exceeds the maximum supported length of %d bytes.',
                    Dn::MAX_LENGTH,
                ));
            }
        }
    }

    private static function parentOf(string $lcDn): ?string
    {
        $parent = Dn::canonicalParent($lcDn);

        return $parent === ''
            ? null
            : $parent;
    }

    private function forgetChild(string $lcDn): void
    {
        $parent = self::parentOf($lcDn);
        if ($parent === null || !isset($this->childrenOf[$parent][$lcDn])) {
            return;
        }

        unset($this->childrenOf[$parent][$lcDn]);
        if ($this->childrenOf[$parent] === []) {
            unset($this->childrenOf[$parent]);
        }
    }

    /**
     * The entries naming this one through a linked attribute, which is what its back-link holds.
     *
     * @return list<string>
     */
    private function namingEntries(
        Dn $target,
        string $linked,
    ): array {
        return $this->ownersByTarget(
            $this->entries,
            $linked,
        )[$target->normalizedString()] ?? [];
    }

    /**
     * @param array<string> $held
     * @param list<string> $removed
     *
     * @return list<string>
     */
    private function withoutLinkValues(
        string $name,
        array $held,
        array $removed,
    ): array {
        $gone = [];

        foreach ($removed as $value) {
            $gone[$this->linkIdentity(
                $name,
                $value,
            )] = true;
        }
        $kept = [];

        foreach ($held as $value) {
            if (!isset($gone[$this->linkIdentity($name, $value)])) {
                $kept[] = $value;
            }
        }

        return $kept;
    }

    /**
     * Two values share an identity when they name the same entry with the same uid, however either is spelled.
     */
    private function linkIdentity(
        string $name,
        string $value,
    ): string {
        return $this->linkedAttributes->targetOf(
            $name,
            $value,
        )->identity();
    }

    /**
     * Refuses a write before it changes anything when a linked value it adds carries a uid no store keeps.
     *
     * @throws OperationException when a value carries a uid longer than a store keeps
     */
    private function assertLinksStorable(
        Entry $entry,
        LinkDelta $links,
    ): void {
        $added = $this->linksAdded(
            $entry,
            $links,
        );

        foreach ($added as $name => $values) {
            foreach ($values as $value) {
                $this->linkedAttributes->targetOf(
                    $name,
                    $value,
                )->assertStorable();
            }
        }
    }

    /**
     * The linked values a write adds: every one the entry carries when written whole, or those a delta names.
     *
     * @return array<string, list<string>>
     */
    private function linksAdded(
        Entry $entry,
        LinkDelta $links,
    ): array {
        if ($links->isUntouched()) {
            return [];
        }
        if ($links->isEmpty()) {
            return $this->linkedAttributes->valuesOf($entry);
        }
        $added = [];

        foreach ($links->names() as $name) {
            $added[$name] = $links->added($name);
        }

        return $added;
    }

    /**
     * The entry carrying the linked values another holds, under the names a read from storage returns them by.
     */
    private function withLinksOf(
        Entry $entry,
        ?Entry $holder,
    ): Entry {
        $held = $holder === null
            ? []
            : $this->linkedAttributes->valuesOf($holder);

        if ($held === []) {
            return $entry;
        }
        $restored = $entry->makeCopy();

        foreach ($held as $name => $values) {
            $restored->set(
                $this->linkedAttributes->primaryName($name),
                ...$values,
            );
        }

        return $restored;
    }

    /**
     * A delta names only what changes, and the entry carrying it no longer holds the attribute it changes.
     */
    private function withLinks(
        Entry $entry,
        LinkDelta $links,
        ?Entry $previous,
    ): Entry {
        if ($links->isUntouched()) {
            return $this->withLinksOf(
                $entry,
                $previous,
            );
        }

        // Written whole, the entry holds every value it links, though under the client's spelling.
        if ($links->isEmpty()) {
            return $this->linkedAttributes->withSchemaNames($entry);
        }
        $updated = $entry->makeCopy();

        foreach ($links->names() as $name) {
            $values = array_merge(
                $this->withoutLinkValues(
                    $name,
                    $previous?->get($name, true)?->getValues() ?? [],
                    $links->removed($name),
                ),
                $links->added($name),
            );

            $values === []
                ? $updated->reset($name)
                : $updated->set(
                    $this->linkedAttributes->primaryName($name),
                    ...$values,
                );
        }

        return $updated;
    }
}
