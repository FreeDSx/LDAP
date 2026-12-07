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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer;

use Closure;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\MissingEntryUuidException;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoEntryWriteDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoNamingContextDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoRowLockDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\DescendantScope;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\LockableTable;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\EntryRowCodec;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Statement\PdoColumnCastTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Support\SubtreeRename;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\RowLockableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\DnTooLongException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\EntryAlreadyExistsException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\EntryUuidTakenException;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\PartialValuesException;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use PDOException;

/**
 * Writes entries and their index rows.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class EntryWriter implements WriteEntryInterface, RowLockableInterface
{
    use PdoColumnCastTrait;

    /**
     * DNs per batched delete, well inside the placeholder limits of every supported driver.
     */
    private const DELETE_BATCH_SIZE = 500;

    public function __construct(
        private PdoConnection $connection,
        private PdoEntryWriteDialectInterface&PdoRowLockDialectInterface&PdoNamingContextDialectInterface $dialect,
        private ReadEntryInterface $reader,
        private EntryIndexWriter $indexes,
        private EntryLinkWriter $links,
        private PendingLinkWriter $pending,
        private EntryRowCodec $codec,
        private PdoErrorFactory $errors,
        private DescendantScope $renameScope,
    ) {}

    /**
     * @throws EntryAlreadyExistsException when the DN is already taken
     * @throws EntryUuidTakenException when another entry already holds the entryUUID
     * @throws DnTooLongException when the DN exceeds what the database can store
     * @throws PartialValuesException when an attribute holds only a range of its values
     * @throws MissingEntryUuidException when the entry carries no entryUUID
     */
    public function insert(Entry $entry): void
    {
        $stored = StoredDn::of($entry->getDn());

        $this->assertDnFits($stored);
        $this->assertWhole($entry);

        $this->connection->atomic(function () use ($entry, $stored): void {
            $namingContextId = $this->namingContextIdFor($stored);
            // The unique keys are the arbiter, since a row lock on a DN that holds no row locks only the gap.
            $this->insertRow(
                $entry,
                $stored,
                $namingContextId,
            );
            $this->adoptOrphansBelow(
                $stored,
                $namingContextId,
            );

            $entryId = $this->entryIdFor($stored->normalized);
            $this->indexes->rewrite(
                $entryId,
                $entry,
                $namingContextId,
            );
            $this->links->writeNew(
                $entryId,
                $entry,
            );

            // The entry may be the one other entries were waiting on to resolve their own values.
            $this->pending->promote($stored->normalized);
        });
    }

    /**
     * @throws EntryUuidTakenException when another entry already holds the entryUUID
     * @throws DnTooLongException when the DN exceeds what the database can store
     * @throws PartialValuesException when an attribute holds only a range of its values
     * @throws MissingEntryUuidException when the entry carries no entryUUID
     */
    public function store(
        Entry $entry,
        bool $rebuildIndexes = false,
        LinkDelta $links = new LinkDelta(),
    ): void {
        $stored = StoredDn::of($entry->getDn());
        $uuid = $entry->getUuidOrFail();

        $this->assertDnFits($stored);
        $this->assertWhole($entry);

        $this->connection->atomic(function () use ($entry, $stored, $uuid, $rebuildIndexes, $links): void {
            $storedContextId = $this->claimRow(
                $stored->normalized,
                $uuid,
            );

            // Read the row we are about to overwrite under its write lock, so the diff is against what is actually
            // stored; a second writer then repairs whatever the first left behind instead of drifting from it.
            $current = $storedContextId !== null && !$rebuildIndexes
                ? $this->indexedEntry($stored->normalized)
                : null;

            $namingContextId = $this->namingContextIdFor($stored);

            if ($storedContextId !== null) {
                $this->updateRow(
                    $entry,
                    $stored,
                    $namingContextId,
                    $storedContextId,
                );
            } else {
                $this->insertRow(
                    $entry,
                    $stored,
                    $namingContextId,
                );
                $this->adoptOrphansBelow(
                    $stored,
                    $namingContextId,
                );
            }

            // Neither write reports the key, so it is read back before the index rows are written.
            $entryId = $this->entryIdFor($stored->normalized);

            if ($current === null) {
                $this->indexes->rewrite(
                    $entryId,
                    $entry,
                    $namingContextId,
                );
            } else {
                $this->indexes->update(
                    $entryId,
                    $entry,
                    $current,
                    $namingContextId,
                );
            }

            $this->storeLinks(
                $entryId,
                $entry,
                $links,
                isNew: $storedContextId === null,
            );

            // The write may be what puts the entry there, so it can settle what others were waiting on.
            $this->pending->promote($stored->normalized);
        });
    }

    /**
     * Re-keys the subtree, restamping the sidecar rows of what lands in another context.
     *
     * @throws EntryAlreadyExistsException when the new DN is already taken
     * @throws DnTooLongException when a resulting DN exceeds what the database can store
     */
    public function renameSubtree(
        Dn $from,
        Dn $to,
    ): void {
        $this->assertDnFits(StoredDn::of($to));

        $this->connection->atomic(function () use ($from, $to): void {
            // Locked before the walk reads it, so a concurrent rename of the same base cannot interleave with this one.
            $base = $this->lockedEntry($from->normalize());

            if ($base === null) {
                return;
            }

            $rename = new SubtreeRename(
                $from,
                $to,
                $base->getDn()->toString(),
            );
            // Either clash names the new base, since a descendant's name can only be taken where the base exists.
            $landsOn = $to->normalize();
            $destParentLcDn = $landsOn->getParent()?->toString() ?? '';
            // A move can cross naming contexts, placing the whole subtree in the context of where it lands.
            $destNamingContextId = $this->inheritedOrNewNamingContext(
                $landsOn,
                $rename->lcTo,
                $rename->toDisplay,
            );
            $this->restampMovedSidecar(
                $rename,
                $destNamingContextId,
            );

            $this->translatingRefusal(
                function () use ($rename, $destNamingContextId): void {
                    $this->connection->execute(
                        $this->dialect->queryRenameDescendants($this->renameScope),
                        $this->renameDescendantParams(
                            $rename,
                            $destNamingContextId,
                        ),
                    );
                },
                $landsOn,
            );

            $this->translatingRefusal(
                function () use ($rename, $destParentLcDn, $destNamingContextId): void {
                    $this->connection->execute(
                        $this->dialect->queryRenameEntry(),
                        [
                            $rename->toDisplay,
                            $rename->lcTo,
                            $destParentLcDn,
                            $destNamingContextId,
                            $rename->lcFrom,
                        ],
                    );
                },
                $landsOn,
            );

            // A moved subtree can put many DNs in place at once, so nothing narrows which parked values may settle.
            $this->pending->promote();
        });
    }

    public function remove(Dn $dn): void
    {
        $this->connection->execute(
            $this->dialect->queryDelete(),
            [$dn->normalizedString()],
        );
    }

    /**
     * Chunked so the placeholder count stays inside driver limits and full chunks share one prepared statement.
     *
     * @param list<Dn> $dns
     */
    public function removeAll(array $dns): int
    {
        return $this->connection->joinAtomic(function () use ($dns): int {
            $removed = 0;

            foreach (array_chunk($dns, self::DELETE_BATCH_SIZE) as $chunk) {
                $removed += $this->connection
                    ->execute(
                        $this->dialect->queryDeleteIn(count($chunk)),
                        array_map(
                            static fn(Dn $dn): string => $dn->normalizedString(),
                            $chunk,
                        ),
                    )
                    ->rowCount();
            }

            return $removed;
        });
    }

    public function lockForWrite(array $dns): array
    {
        $held = $this->dialect->lockRowForWrite(
            $this->connection->pdo(),
            LockableTable::Entries,
            array_map(
                static fn(Dn $dn): string => $dn->normalizedString(),
                $dns,
            ),
        );

        return array_map(
            static fn(string|int $key): Dn => Dn::fromCanonical((string) $key),
            $held,
        );
    }

    public function lockForReference(Dn $dn): bool
    {
        return $this->dialect->lockRowForReference(
            $this->connection->pdo(),
            LockableTable::Entries,
            $dn->normalizedString(),
        );
    }

    /**
     * The naming context the row at the DN holds this entry in, or null when it holds none, deleting it first when
     * it holds a different one.
     */
    private function claimRow(
        Dn $normDn,
        string $uuid,
    ): ?int {
        $this->lockForWrite([$normDn]);
        $row = $this->connection
            ->execute(
                $this->dialect->queryEntryUuidAndContext(),
                [$normDn->toString()],
            )
            ->fetch();

        if (!is_array($row)) {
            return null;
        }
        if ($this->stringColumn($row['entry_uuid'] ?? null) === $uuid) {
            return $this->intColumn($row['naming_context_id'] ?? null);
        }
        $this->remove($normDn);

        return null;
    }

    /**
     * @throws EntryAlreadyExistsException
     * @throws EntryUuidTakenException
     */
    private function insertRow(
        Entry $entry,
        StoredDn $stored,
        int $namingContextId,
    ): void {
        $this->translatingRefusal(
            function () use ($entry, $stored, $namingContextId): void {
                $this->connection->execute($this->dialect->queryInsert(), [
                    $entry->getUuidOrFail(),
                    $stored->lcDn,
                    $stored->dn,
                    $stored->parentLcDn,
                    $namingContextId,
                    $this->codec->encode($entry),
                ]);
            },
            $stored->normalized,
        );
    }

    /**
     * Rewrites the row, taking the stored subtree beneath it along when the write moves it to another context.
     */
    private function updateRow(
        Entry $entry,
        StoredDn $stored,
        int $namingContextId,
        int $storedContextId,
    ): void {
        if ($storedContextId !== $namingContextId) {
            $this->moveContextBelow(
                $stored,
                $storedContextId,
                $namingContextId,
            );
            // The index rows the write leaves unchanged keep whatever context they carry.
            $this->restampEntrySidecar(
                $stored->lcDn,
                $namingContextId,
            );
        }
        $this->connection->execute($this->dialect->queryUpdate(), [
            $stored->dn,
            $stored->parentLcDn,
            $namingContextId,
            $this->codec->encode($entry),
            $stored->lcDn,
        ]);
    }

    /**
     * The naming context a written entry belongs to: its nearest stored ancestor's, or one minted for a new root.
     */
    private function namingContextIdFor(StoredDn $stored): int
    {
        return $this->inheritedOrNewNamingContext(
            $stored->normalized,
            $stored->lcDn,
            $stored->dn,
        );
    }

    /**
     * The nearest stored ancestor's context, which a DN-descendant shares across an unstored ancestor, or a new root minted for the entry's own DN.
     */
    private function inheritedOrNewNamingContext(
        Dn $normalized,
        string $ownLcDn,
        string $ownDn,
    ): int {
        for ($ancestor = $normalized->getParent(); $ancestor !== null; $ancestor = $ancestor->getParent()) {
            $ancestorLcDn = $ancestor->toString();

            if ($ancestorLcDn === '') {
                break;
            }
            $inherited = $this->connection
                ->execute(
                    $this->dialect->queryNamingContextIdByEntry(),
                    [$ancestorLcDn],
                )
                ->fetchIntColumn();

            if ($inherited !== null) {
                return $inherited;
            }
        }

        return $this->resolveOrCreateNamingContext(
            $ownLcDn,
            $ownDn,
        );
    }

    /**
     * The id of the naming context at the suffix, recording it first when no row holds it yet.
     *
     * @throws RuntimeException when the row written in this transaction cannot be read back
     */
    private function resolveOrCreateNamingContext(
        string $lcSuffix,
        string $suffix,
    ): int {
        $this->connection->execute(
            $this->dialect->queryInsertNamingContext(),
            [
                $lcSuffix,
                $suffix,
            ],
        );
        $id = $this->connection
            ->execute(
                $this->dialect->queryNamingContextIdBySuffix(),
                [$lcSuffix],
            )
            ->fetchIntColumn();

        if ($id === null) {
            throw new RuntimeException(sprintf(
                'The naming context "%s" has no storage key.',
                $suffix,
            ));
        }

        return $id;
    }

    /**
     * Restamps an already-stored subtree beneath the entry to its context when the entry is written in above it.
     */
    private function adoptOrphansBelow(
        StoredDn $stored,
        int $namingContextId,
    ): void {
        // A subtree reached only across an unstored ancestor is left for a reindex.
        if (!$this->reader->hasChildren($stored->normalized)) {
            return;
        }
        $this->connection->execute(
            $this->dialect->querySidecarRestampDescendants(DescendantScope::ParentLinks),
            [
                $namingContextId,
                DescendantScope::ParentLinks->bindingFor($stored->lcDn),
                $namingContextId,
            ],
        );
        $this->connection->execute(
            $this->dialect->queryAdoptDescendants(),
            [
                $namingContextId,
                $stored->lcDn,
            ],
        );
    }

    /**
     * Moves the stored entries beneath the entry that shared its previous context into the one it now has.
     */
    private function moveContextBelow(
        StoredDn $stored,
        int $previousContextId,
        int $namingContextId,
    ): void {
        $params = [
            $namingContextId,
            $previousContextId,
            DescendantScope::DnSuffix->bindingFor($stored->lcDn),
        ];
        // The sidecar goes first, as it picks the entries to restamp by the context their rows still carry.
        $this->connection->execute(
            $this->dialect->querySidecarRestampContextBelow(),
            $params,
        );
        $this->connection->execute(
            $this->dialect->queryMoveContextBelow(),
            $params,
        );
    }

    /**
     * Restamps the index rows of what a rename moves into another context, before the rename re-keys it.
     */
    private function restampMovedSidecar(
        SubtreeRename $rename,
        int $destNamingContextId,
    ): void {
        $this->restampEntrySidecar(
            $rename->lcFrom,
            $destNamingContextId,
        );
        $this->connection->execute(
            $this->dialect->querySidecarRestampDescendants($this->renameScope),
            [
                $destNamingContextId,
                $this->renameScope->bindingFor($rename->lcFrom),
                $destNamingContextId,
            ],
        );
    }

    /**
     * Restamps the index rows of the entry at the DN when its own row is in another context.
     */
    private function restampEntrySidecar(
        string $lcDn,
        int $namingContextId,
    ): void {
        $this->connection->execute(
            $this->dialect->querySidecarRestampEntry(),
            [
                $namingContextId,
                $lcDn,
                $namingContextId,
            ],
        );
    }

    /**
     * Runs a write, turning the driver failures the dialect recognises into the directory conditions they mean.
     *
     * @param Closure(): void $write
     * @param ?Dn $landsOn The DN the write lands on, or under.
     * @throws EntryAlreadyExistsException
     * @throws EntryUuidTakenException
     * @throws DnTooLongException
     */
    private function translatingRefusal(
        Closure $write,
        ?Dn $landsOn = null,
    ): void {
        try {
            $write();
        } catch (PDOException $e) {
            $error = $this->errors->of($e);

            if ($landsOn !== null && $error->isDuplicateDn()) {
                throw new EntryAlreadyExistsException(
                    sprintf('Entry already exists: %s', $landsOn->toString()),
                    previous: $e,
                );
            }
            if ($landsOn !== null && $error->isDuplicateEntryUuid()) {
                throw new EntryUuidTakenException(
                    sprintf('Another entry already holds the entryUUID of: %s', $landsOn->toString()),
                    previous: $e,
                );
            }
            if ($error->isValueTooLong()) {
                throw new DnTooLongException(
                    sprintf(
                        'The resulting DN exceeds the storage backend limit of %d bytes.',
                        $this->dialect->maxDnLength() ?? 0,
                    ),
                    previous: $e,
                );
            }

            throw $e;
        }
    }

    /**
     * The stored entry, locked for the rest of this transaction, or null when there is none.
     */
    private function lockedEntry(Dn $normDn): ?Entry
    {
        $this->lockForWrite([$normDn]);

        return $this->indexedEntry($normDn);
    }

    /**
     * The stored entry as its sidecar index sees it, or null when there is none.
     */
    private function indexedEntry(Dn $normDn): ?Entry
    {
        // Only the sidecar index is diffed against this, and no linked value is ever indexed there.
        return $this->reader->find(
            $normDn,
            new EntryProjection(linkCap: 0),
        );
    }

    /**
     * @throws PartialValuesException
     */
    private function assertWhole(Entry $entry): void
    {
        foreach ($entry->getAttributes() as $attribute) {
            foreach ($attribute->getOptions() as $option) {
                if ($option->isRange()) {
                    throw new PartialValuesException($attribute->getName());
                }
            }
        }
    }

    /**
     * The DN lengths are counted in characters, matching what the dialect's SUBSTR and length functions slice on.
     *
     * @return list<string|int>
     */
    private function renameDescendantParams(
        SubtreeRename $rename,
        int $destNamingContextId,
    ): array {
        $storedLength = mb_strlen($rename->fromDisplay, 'UTF-8');
        $canonicalLength = mb_strlen($rename->lcFrom, 'UTF-8');

        return [
            $storedLength,
            $rename->fromDisplay,
            $storedLength,
            $rename->toDisplay,
            $canonicalLength,
            $rename->lcTo,
            $canonicalLength,
            $rename->lcTo,
            $canonicalLength,
            $rename->lcTo,
            $destNamingContextId,
            $this->renameScope->bindingFor($rename->lcFrom),
        ];
    }

    /**
     * @throws RuntimeException when the row was written in this transaction but cannot be read back
     */
    private function entryIdFor(Dn $normDn): int
    {
        $row = $this->connection
            ->execute(
                $this->dialect->queryEntryId(),
                [$normDn->toString()],
            )
            ->fetch();

        if (!is_array($row) || !is_numeric($row['entry_id'] ?? null)) {
            throw new RuntimeException(sprintf(
                'The entry "%s" has no storage key.',
                $normDn->toString(),
            ));
        }

        return (int) $row['entry_id'];
    }

    /**
     * A delta names the values to change, since an entry carrying one no longer holds the attribute it changes.
     *
     * @param bool $isNew Whether the write is what put the entry there, which leaves it holding no links to diff.
     */
    private function storeLinks(
        int $entryId,
        Entry $entry,
        LinkDelta $links,
        bool $isNew,
    ): void {
        if ($links->isUntouched()) {
            return;
        }

        if (!$links->isEmpty()) {
            $this->links->apply($entryId, $links);

            return;
        }

        $isNew
            ? $this->links->writeNew($entryId, $entry)
            : $this->links->write($entryId, $entry);
    }

    /**
     * Both forms are stored, and normalising re-escapes, so the canonical form is not always the shorter of the two.
     *
     * @throws DnTooLongException when either stored form exceeds the dialect's maximum supported length
     */
    private function assertDnFits(StoredDn $stored): void
    {
        $max = $this->dialect->maxDnLength();
        if ($max === null) {
            return;
        }

        foreach ([$stored->dn, $stored->lcDn] as $dn) {
            $length = strlen($dn);
            if ($length <= $max) {
                continue;
            }

            throw new DnTooLongException(
                sprintf(
                    'DN length %d exceeds the storage backend limit of %d bytes.',
                    $length,
                    $max,
                ),
            );
        }
    }
}
