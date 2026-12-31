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

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\MissingEntryUuidException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Link\MemoryLinkApplier;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Link\MemoryLinkIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Link\MemoryLinkProjector;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\MemoryDataset;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\MemoryEntryLister;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\MemoryIndexShape;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\MemoryStoreReader;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Equality\MemoryEqualityIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Equality\MemoryEqualityKeys;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Support\DefaultHasChildrenTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Support\SubtreeRename;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkedValueLookupInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\SchemaAdoption\SchemaFingerprintStoreInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\TransactionListener\TransactionListenerInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\TransactionListener\TransactionListenerList;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\TransactionListener\TransactionListenersInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\DnTooLongException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\EntryAlreadyExistsException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\EntryUuidTakenException;
use FreeDSx\Ldap\Server\Backend\Storage\Link\AskedLinks;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use Throwable;

use function array_keys;
use function array_map;
use function array_values;
use function sprintf;
use function strlen;
use function strtolower;

/**
 * Array-backed storage for a runner that serves every connection from one process, such as Swoole.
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
    LinkedValueLookupInterface,
    SchemaFingerprintStoreInterface
{
    use DefaultHasChildrenTrait;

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
    private array $dnByUuid = [];

    /**
     * Held only for a parent with at least one child, so one level is read without scanning every entry.
     *
     * @var array<string, array<string, true>> child normalised DN strings, keyed by their parent's
     */
    private array $childrenOf = [];

    private MemoryLinkIndex $linkIndex;

    private MemoryEqualityIndex $equalityIndex;

    private ?string $schemaFingerprint = null;

    private int $atomicDepth = 0;

    private readonly TransactionListenerList $listeners;

    private readonly MemoryStoreReader $reader;

    private readonly MemoryIndexShape $indexShape;

    public function __construct(
        LinkedAttributes $linkedAttributes,
        MemoryEqualityKeys $equalityKeys,
        MemoryEntryLister $lister,
        private readonly MemoryLinkApplier $linkApplier,
        MemoryLinkProjector $linkProjector,
    ) {
        // The indexes are this store's own state, which a failed atomic operation swaps for their snapshots.
        $this->linkIndex = new MemoryLinkIndex($linkedAttributes);
        $this->equalityIndex = new MemoryEqualityIndex($equalityKeys);
        $this->listeners = new TransactionListenerList();
        $this->indexShape = MemoryIndexShape::of(
            $linkedAttributes,
            $equalityKeys,
        );
        $this->reader = new MemoryStoreReader(
            $this,
            $linkedAttributes,
            $lister,
            $linkProjector,
        );
    }

    public function find(
        Dn $dn,
        EntryProjection $projection = new EntryProjection(),
    ): ?Entry {
        return $this->reader->find(
            $dn,
            $projection,
        );
    }

    public function findByUuid(
        string $uuid,
        EntryProjection $projection = new EntryProjection(),
    ): ?Entry {
        return $this->reader->findByUuid(
            $uuid,
            $projection,
        );
    }

    public function exists(Dn $dn): bool
    {
        return isset($this->entries[$dn->normalizedString()]);
    }

    public function countListed(StorageListOptions $options): ?int
    {
        return $this->reader->countListed($options);
    }

    public function countAhead(
        StorageListOptions $options,
        string $assertion,
    ): ?int {
        return $this->reader->countAhead(
            $options,
            $assertion,
        );
    }

    public function list(StorageListOptions $options): EntryStream
    {
        return $this->reader->list($options);
    }

    public function entriesAt(
        array $targets,
        EntryProjection $projection = new EntryProjection(),
    ): array {
        return $this->reader->entriesAt(
            $targets,
            $projection,
        );
    }

    /**
     * What the indexes are keyed by, which a reader built for another configuration must share.
     */
    public function indexShape(): MemoryIndexShape
    {
        return $this->indexShape;
    }

    /**
     * The held entries, keyed by normalised DN string, which a reader must copy before handing out.
     *
     * @return array<string, Entry>
     */
    public function heldEntries(): array
    {
        return $this->entries;
    }

    /**
     * The normalised DN of the entry holding the entryUUID, matched case-insensitively.
     */
    public function heldDnOf(string $uuid): ?string
    {
        return $this->dnByUuid[strtolower($uuid)] ?? null;
    }

    /**
     * The links, read by the given linked attributes.
     */
    public function linksReadBy(LinkedAttributes $linkedAttributes): MemoryLinkIndex
    {
        return $this->linkIndex->readBy($linkedAttributes);
    }

    /**
     * A snapshot of the entries and indexes for one list, unaffected by writes made while it is walked.
     */
    public function dataset(LinkedAttributes $linkedAttributes): MemoryDataset
    {
        $links = $this->linkIndex->readBy($linkedAttributes);

        return new MemoryDataset(
            $this->entries,
            $this->keys,
            $this->childrenOf,
            $links === $this->linkIndex
                ? clone $links
                : $links,
            clone $this->equalityIndex,
        );
    }

    public function childDNs(array $parents): array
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
            throw new EntryAlreadyExistsException(sprintf(
                'Entry already exists: %s',
                $lcDn,
            ));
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
        $this->assertUuidFreeFor(
            $uuid,
            $lcDn,
        );
        $this->linkApplier->assertStorable(
            $entry,
            $links,
        );

        if (($this->entries[$lcDn] ?? null)?->getUuid() !== $uuid) {
            $this->remove($entry->getDn());
        }
        $this->rememberChild($lcDn);
        $previous = $this->entries[$lcDn] ?? null;
        $this->keys[$lcDn] ??= $this->nextKey++;
        $held = self::packed($this->linkApplier->applyLinks(
            $entry,
            $links,
            $previous,
        ));
        $this->entries[$lcDn] = $held;
        $this->dnByUuid[$uuid] = $lcDn;
        $this->linkIndex->recordWrite(
            $lcDn,
            $held,
            $links,
            $previous,
        );
        $this->equalityIndex->recordWrite(
            $lcDn,
            $held,
            $previous,
        );
    }

    /**
     * @throws EntryAlreadyExistsException when the new DN, or one a descendant moves to, is already taken
     * @throws DnTooLongException when a renamed entry exceeds the maximum supported DN length
     */
    public function renameSubtree(
        Dn $from,
        Dn $to,
    ): void {
        $base = $this->entries[$from->normalizedString()] ?? null;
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
        $this->moveIndexedEntries($rename);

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
            $lcDn = (string) $lcDn;
            $this->dnByUuid[$entry->getUuidOrFail()] = $lcDn;
            $parent = self::parentOf($lcDn);
            if ($parent !== null) {
                $this->childrenOf[$parent][$lcDn] = true;
            }
        }
    }

    public function remove(Dn $dn): void
    {
        $lcDn = $dn->normalizedString();
        $existing = $this->entries[$lcDn] ?? null;

        if ($existing === null) {
            return;
        }

        $uuid = $existing->getUuid();
        if ($uuid !== null) {
            unset($this->dnByUuid[$uuid]);
        }
        $this->linkIndex->forgetOwner(
            $lcDn,
            $existing,
        );
        $this->equalityIndex->forget(
            $lcDn,
            $existing,
        );
        unset($this->entries[$lcDn], $this->keys[$lcDn]);
        $this->forgetChild($lcDn);
    }

    public function removeAll(array $targets): int
    {
        $removed = 0;

        foreach ($targets as $dn) {
            $removed += isset($this->entries[$dn->normalizedString()]) ? 1 : 0;
            $this->remove($dn);
        }

        return $removed;
    }

    /**
     * Snapshots store state via copy-on-write and restores it if the operation throws.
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

        $entries = $this->entries;
        $keys = $this->keys;
        $nextKey = $this->nextKey;
        $dnByUuid = $this->dnByUuid;
        $childrenOf = $this->childrenOf;
        $linkIndex = clone $this->linkIndex;
        $equalityIndex = clone $this->equalityIndex;
        $schemaFingerprint = $this->schemaFingerprint;
        $this->atomicDepth = 1;

        try {
            $produced = $operation();
            $this->listeners->beforeCommit();
        } catch (Throwable $e) {
            $this->entries = $entries;
            $this->keys = $keys;
            $this->nextKey = $nextKey;
            $this->dnByUuid = $dnByUuid;
            $this->childrenOf = $childrenOf;
            $this->linkIndex = $linkIndex;
            $this->equalityIndex = $equalityIndex;
            $this->schemaFingerprint = $schemaFingerprint;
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

    public function holdSchemaFingerprint(): ?string
    {
        return $this->schemaFingerprint;
    }

    public function lockSchemaFingerprint(): void {}

    public function recordSchemaFingerprint(string $fingerprint): void
    {
        $this->schemaFingerprint = $fingerprint;
    }

    public function rootDnList(): array
    {
        return $this->reader->rootDnList();
    }

    public function heldLinkValues(
        Dn $owner,
        string $attribute,
        AskedLinks $asked,
    ): array {
        return $this->linkIndex->heldLinkValues(
            $owner,
            $attribute,
            $asked,
            $this->entries,
        );
    }

    /**
     * Which of the asked values the entry holds under exactly the description, which is what a write asks.
     *
     * @return list<string>
     */
    public function heldLinkValuesUnder(
        Dn $owner,
        string $description,
        AskedLinks $asked,
    ): array {
        return $this->linkIndex->heldLinkValuesUnder(
            $owner,
            $description,
            $asked,
            $this->entries,
        );
    }

    public function anyLinkValue(
        Dn $owner,
        string $attribute,
    ): ?string {
        return $this->reader->anyLinkValue(
            $owner,
            $attribute,
        );
    }

    public function linkValues(
        Dn $owner,
        string $attribute,
    ): array {
        return $this->reader->linkValues(
            $owner,
            $attribute,
        );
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

    /**
     * Moves what each index holds for every entry the rename carries to its new DN.
     */
    private function moveIndexedEntries(SubtreeRename $rename): void
    {
        foreach ($this->entries as $lcDn => $entry) {
            $lcDn = (string) $lcDn;

            if (!$rename->covers(Dn::fromCanonical($lcDn))) {
                continue;
            }
            $toLcDn = $rename->canonicalFor($lcDn);
            $this->linkIndex->moveOwner(
                $lcDn,
                $toLcDn,
                $entry,
            );
            $this->equalityIndex->move(
                $lcDn,
                $toLcDn,
                $entry,
            );
        }
    }

    private static function parentOf(string $lcDn): ?string
    {
        $parent = Dn::canonicalParent($lcDn);

        return $parent === ''
            ? null
            : $parent;
    }

    /**
     * @throws EntryUuidTakenException when an entry at another DN holds the entryUUID
     */
    private function assertUuidFreeFor(
        string $uuid,
        string $lcDn,
    ): void {
        $holder = $this->dnByUuid[$uuid] ?? $lcDn;

        if ($holder === $lcDn) {
            return;
        }

        throw new EntryUuidTakenException(sprintf(
            'Another entry already holds the entryUUID of: %s',
            $lcDn,
        ));
    }

    /**
     * Held entries keep a packed attribute copy with no pending changes or caller-shared attribute objects.
     */
    private static function packed(Entry $entry): Entry
    {
        return Entry::raw(
            $entry->getDn(),
            array_map(
                static fn(Attribute $attribute): Attribute => clone $attribute,
                array_values($entry->getAttributes()),
            ),
        );
    }

    private function rememberChild(string $lcDn): void
    {
        $parent = self::parentOf($lcDn);
        if ($parent !== null) {
            $this->childrenOf[$parent][$lcDn] = true;
        }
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
}
