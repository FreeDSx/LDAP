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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoRowLockDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\DescendantScope;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\LockableTable;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\EntryRowCodec;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\NamingContext\NamingContextKeys;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoEntryUpdateTarget;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Statement\PdoColumnCastTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Support\SubtreeRename;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\RowLockableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\EntryUpdateTarget;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteUpdateTargetInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\CrossContextMoveException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\DnTooLongException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\EntryAlreadyExistsException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\EntryUuidTakenException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OutsideNamingContextException;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\PartialValuesException;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use PDO;
use PDOException;

/**
 * Writes entries and their index rows.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class EntryWriter implements WriteEntryInterface, RowLockableInterface, WriteUpdateTargetInterface
{
    use PdoColumnCastTrait;

    /**
     * DNs per batched delete, well inside the placeholder limits of every supported driver.
     */
    private const DELETE_BATCH_SIZE = 500;

    public function __construct(
        private PdoConnection $connection,
        private PdoEntryWriteDialectInterface&PdoRowLockDialectInterface $dialect,
        private ReadEntryInterface $reader,
        private EntryIndexWriter $indexes,
        private EntryLinkWriter $links,
        private PendingLinkWriter $pending,
        private EntryRowCodec $codec,
        private PdoErrorFactory $errors,
        private DescendantScope $renameScope,
        private NamingContextKeys $keys,
    ) {}

    /**
     * @throws EntryAlreadyExistsException when the DN is already taken
     * @throws EntryUuidTakenException when another entry already holds the entryUUID
     * @throws DnTooLongException when the DN exceeds what the database can store
     * @throws PartialValuesException when an attribute holds only a range of its values
     * @throws MissingEntryUuidException when the entry carries no entryUUID
     * @throws OutsideNamingContextException when no declared naming context holds the DN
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

            $entryId = $this->entryIdFor($stored->normalized);
            $this->indexes->writeNew(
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
     * @throws OutsideNamingContextException when no declared naming context holds the DN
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
            $held = $this->claimRow(
                $stored->normalized,
                $uuid,
            );

            // Read the row we are about to overwrite under its write lock, so the diff is against what is actually
            // stored; a second writer then repairs whatever the first left behind instead of drifting from it.
            $current = $held && !$rebuildIndexes
                ? $this->indexedEntry($stored->normalized)
                : null;

            $namingContextId = $this->namingContextIdFor($stored);

            if ($held) {
                $this->updateRow(
                    $entry,
                    $stored,
                    $namingContextId,
                );
            } else {
                $this->insertRow(
                    $entry,
                    $stored,
                    $namingContextId,
                );
            }

            // Neither write reports the key, so it is read back before the index rows are written.
            $entryId = $this->entryIdFor($stored->normalized);
            $this->writeIndexes(
                $entryId,
                $entry,
                $current,
                $namingContextId,
                isNew: !$held,
            );

            $this->storeLinks(
                $entryId,
                $entry,
                $links,
                isNew: !$held,
            );

            if ($held) {
                $this->links->restamp(
                    $entryId,
                    $entry,
                    $current,
                );
            }

            // The write may be what puts the entry there, so it can settle what others were waiting on.
            $this->pending->promote($stored->normalized);
        });
    }

    /**
     * @throws EntryUuidTakenException when another entry already holds the entryUUID
     * @throws DnTooLongException when the DN exceeds what the database can store
     * @throws PartialValuesException when an attribute holds only a range of its values
     * @throws MissingEntryUuidException when the entry carries no entryUUID
     * @throws OutsideNamingContextException when no declared naming context holds the DN
     */
    public function storeUpdate(
        EntryUpdateTarget $target,
        Entry $entry,
        LinkDelta $links,
    ): bool {
        if (!$this->canRewriteInPlace($target, $entry)) {
            $this->store(
                $entry,
                links: $links,
            );

            return !$links->isUntouched();
        }

        $stored = StoredDn::of($entry->getDn());
        $this->assertDnFits($stored);
        $this->assertWhole($entry);

        return $this->connection->joinAtomic(fn(): bool => $this->rewriteTarget(
            $target,
            $entry,
            $stored,
            $links,
        ));
    }

    /**
     * Re-keys the subtree within the naming context it is stored in.
     *
     * @throws EntryAlreadyExistsException when the new DN is already taken
     * @throws DnTooLongException when a resulting DN exceeds what the database can store
     * @throws OutsideNamingContextException when no declared naming context holds the new DN
     * @throws CrossContextMoveException when the new DN lies in another naming context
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
            $this->assertSameContext(
                $from,
                $to,
            );

            $this->translatingRefusal(
                function () use ($rename): void {
                    $this->connection->execute(
                        $this->dialect->queryRenameDescendants($this->renameScope),
                        $this->renameDescendantParams($rename),
                    );
                },
                $landsOn,
            );

            $this->translatingRefusal(
                function () use ($rename, $destParentLcDn): void {
                    $this->connection->execute(
                        $this->dialect->queryRenameEntry(),
                        [
                            $rename->toDisplay,
                            $rename->lcTo,
                            $destParentLcDn,
                            $rename->lcFrom,
                        ],
                    );
                },
                $landsOn,
            );

            $dialectMax = $this->dialect->maxDnLength();

            if ($dialectMax === null || $dialectMax > Dn::MAX_LENGTH) {
                $this->assertDescendantsFit($rename);
            }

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
     * @param list<Dn> $targets
     */
    public function removeAll(array $targets): int
    {
        return $this->connection->joinAtomic(function () use ($targets): int {
            $removed = 0;

            foreach (array_chunk($targets, self::DELETE_BATCH_SIZE) as $chunk) {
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

    public function lockForWrite(array $targets): array
    {
        $held = $this->connection->usingPdo(fn(PDO $pdo): array => $this->dialect->lockRowForWrite(
            $pdo,
            LockableTable::Entries,
            array_map(
                static fn(Dn $dn): string => $dn->normalizedString(),
                $targets,
            ),
        ));

        return array_map(
            static fn(string|int $key): Dn => Dn::fromCanonical((string) $key),
            $held,
        );
    }

    public function lockForReference(Dn $dn): bool
    {
        return $this->connection->usingPdo(fn(PDO $pdo): bool => $this->dialect->lockRowForReference(
            $pdo,
            LockableTable::Entries,
            $dn->normalizedString(),
        ));
    }

    /**
     * Whether the row at the DN holds this entry, deleting it first when it holds a different one.
     */
    private function claimRow(
        Dn $normDn,
        string $uuid,
    ): bool {
        $this->lockForWrite([$normDn]);
        $row = $this->connection
            ->execute(
                $this->dialect->queryEntryUuid(),
                [$normDn->toString()],
            )
            ->fetch();

        if (!is_array($row)) {
            return false;
        }
        if ($this->stringColumn($row['entry_uuid'] ?? null) === $uuid) {
            return true;
        }
        $this->remove($normDn);

        return false;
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
     * @phpstan-assert-if-true PdoEntryUpdateTarget $target
     */
    private function canRewriteInPlace(
        EntryUpdateTarget $target,
        Entry $entry,
    ): bool {
        return $target instanceof PdoEntryUpdateTarget
            && $target->entryUuid === $entry->getUuidOrFail()
            && $target->entry->getDn()->toString() === $entry->getDn()->toString();
    }

    private function rewriteTarget(
        PdoEntryUpdateTarget $target,
        Entry $entry,
        StoredDn $stored,
        LinkDelta $links,
    ): bool {
        $namingContextId = $this->namingContextIdFor($stored);
        $contextChanged = $target->namingContextId !== $namingContextId;

        $this->updateTargetRow(
            $target,
            $entry,
            $stored,
            $namingContextId,
        );
        $this->writeIndexes(
            $target->entryId,
            $entry,
            $contextChanged ? null : $target->entry,
            $namingContextId,
            isNew: false,
        );

        $restated = $this->storeTargetLinks(
            $target,
            $entry,
            $links,
        );
        $this->links->restamp(
            $target->entryId,
            $entry,
            $target->entry,
        );

        return $restated;
    }

    private function storeTargetLinks(
        PdoEntryUpdateTarget $target,
        Entry $entry,
        LinkDelta $links,
    ): bool {
        if ($links->isUntouched()) {
            return false;
        }

        if ($target->linkedValues !== null && $links->isEmpty()) {
            return $this->links->writeIfChanged(
                $target->entryId,
                $entry,
                $target->linkedValues,
                $target->hasPendingLinks,
            );
        }

        $this->storeLinks(
            $target->entryId,
            $entry,
            $links,
            isNew: false,
        );

        return true;
    }

    private function updateTargetRow(
        PdoEntryUpdateTarget $target,
        Entry $entry,
        StoredDn $stored,
        int $namingContextId,
    ): void {
        if ($target->namingContextId !== $namingContextId) {
            $this->updateRow(
                $entry,
                $stored,
                $namingContextId,
            );

            return;
        }

        $this->connection->execute(
            $this->dialect->queryUpdateAttributes(),
            [
                $this->codec->encode($entry),
                $target->entryId,
            ],
        );
    }

    private function updateRow(
        Entry $entry,
        StoredDn $stored,
        int $namingContextId,
    ): void {
        $this->connection->execute($this->dialect->queryUpdate(), [
            $stored->dn,
            $stored->parentLcDn,
            $namingContextId,
            $this->codec->encode($entry),
            $stored->lcDn,
        ]);
    }

    /**
     * The key of the declared naming context the entry's DN falls in.
     *
     * @throws OutsideNamingContextException when no declared naming context holds the DN
     */
    private function namingContextIdFor(StoredDn $stored): int
    {
        return $this->keys->keyOf($stored->normalized);
    }

    /**
     * A rename never rewrites the naming-context key its rows carry.
     *
     * @throws CrossContextMoveException when the new DN lies in another naming context
     */
    private function assertSameContext(
        Dn $from,
        Dn $to,
    ): void {
        // The destination goes first, as it is the DN a move can take outside every naming context.
        if ($this->keys->keyOf($to->normalize()) === $this->keys->keyOf($from->normalize())) {
            return;
        }

        throw new CrossContextMoveException(
            $from,
            $to,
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
    private function renameDescendantParams(SubtreeRename $rename): array
    {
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

    private function writeIndexes(
        int $entryId,
        Entry $entry,
        ?Entry $current,
        int $namingContextId,
        bool $isNew,
    ): void {
        if ($isNew) {
            $this->indexes->writeNew(
                $entryId,
                $entry,
                $namingContextId,
            );

            return;
        }

        if ($current === null) {
            $this->indexes->rewrite(
                $entryId,
                $entry,
                $namingContextId,
            );

            return;
        }

        $this->indexes->update(
            $entryId,
            $entry,
            $current,
            $namingContextId,
        );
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
            $this->links->apply(
                $entryId,
                $links,
                $entry,
            );

            return;
        }

        $isNew
            ? $this->links->writeNew($entryId, $entry)
            : $this->links->write($entryId, $entry);
    }

    /**
     * Both forms are stored, and normalising re-escapes, so the canonical form is not always the shorter of the two.
     *
     * @throws DnTooLongException when either stored form exceeds the maximum supported length
     */
    private function assertDnFits(StoredDn $stored): void
    {
        $max = $this->effectiveMaxDnLength();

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

    /**
     * @throws DnTooLongException when a renamed descendant exceeds the maximum supported DN length
     */
    private function assertDescendantsFit(SubtreeRename $rename): void
    {
        $row = $this->connection
            ->execute(
                $this->dialect->queryDescendantExceedsDnLength($this->renameScope),
                [
                    $this->renameScope->bindingFor($rename->lcTo),
                    Dn::MAX_LENGTH,
                    Dn::MAX_LENGTH,
                ],
            )
            ->fetch();

        if ($row !== false) {
            throw new DnTooLongException(sprintf(
                'The resulting DN exceeds the maximum supported length of %d bytes.',
                Dn::MAX_LENGTH,
            ));
        }
    }

    private function effectiveMaxDnLength(): int
    {
        $dialectMax = $this->dialect->maxDnLength();

        return $dialectMax === null
            ? Dn::MAX_LENGTH
            : min(
                $dialectMax,
                Dn::MAX_LENGTH,
            );
    }
}
