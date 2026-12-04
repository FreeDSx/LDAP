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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SortKeySpec;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\EntryLinks;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\EntryRowCodec;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterTranslatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SidecarLeaf;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedBatch;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedEntry;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\SortedWindow;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ReadBounds;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use Generator;

/**
 * Streams the entries a list request selects, in bounded batches that seek on rather than holding a cursor open.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class EntryLister implements ListEntryInterface
{
    /**
     * Match ceiling for a composed AND's drivable leaf: below it the leaf is a cheap, complete driver via a near-free probe.
     */
    private const COMPOSED_DRIVER_PROBE_LIMIT = 128;

    /**
     * Rows a single list statement may transfer before the walk seeks on and issues the next one.
     */
    private const FETCH_BATCH_SIZE = 1000;

    /**
     * DNs per read, well inside the placeholder limits of every supported driver.
     */
    private const DN_BATCH_SIZE = 500;

    public function __construct(
        private PdoConnection $connection,
        private PdoListQueryBuilder $queryBuilder,
        private SortedListReader $sortedReader,
        private FilterTranslatorInterface $translator,
        private SqlSortKeys $sortKeys,
        private EntryRowCodec $codec,
        private EntryLinks $links,
    ) {}

    public function list(StorageListOptions $options): EntryStream
    {
        $filterResult = $this->translator->translate($options->filter);

        // A composed filter with a selective drivable leaf streams off that leaf; PHP re-evaluates the full filter.
        $composed = $this->tryComposedStreamingQuery(
            $filterResult,
            $options,
        );
        if ($composed !== null) {
            return EntryStream::positioned(
                $this->generateSingleBatch(
                    $composed,
                    $options,
                ),
                false,
            );
        }

        return $options->sortKeys === []
            ? $this->keysetStream(
                $options,
                $filterResult,
            )
            : $this->sortedStream(
                $options,
                $filterResult,
            );
    }

    /**
     * Read over the parent index in chunks, so the placeholder count stays inside driver limits.
     */
    public function childDns(array $parents): array
    {
        $children = [];

        foreach (array_chunk($parents, self::DN_BATCH_SIZE) as $chunk) {
            $query = $this->queryBuilder->buildChildDns($chunk);
            $statement = $this->connection->execute(
                $query->sql,
                $query->params,
            );

            while (($lcDn = $statement->fetchStringColumn()) !== null) {
                $children[] = $lcDn;
            }
        }

        return $children;
    }

    public function entriesAt(
        array $dns,
        EntryProjection $projection = new EntryProjection(),
    ): array {
        $found = [];

        foreach (array_chunk($dns, self::DN_BATCH_SIZE) as $chunk) {
            $fetched = $this->generateBatch(
                $this->queryBuilder->buildEntriesAt(array_map(
                    static fn(Dn $dn): string => $dn->normalizedString(),
                    $chunk,
                )),
                null,
                $projection,
            );

            foreach ($fetched as $row) {
                $found[$row->entry->getDn()->normalizedString()] = $row->entry;
            }
        }

        return self::inOrderOf(
            $dns,
            $found,
        );
    }

    /**
     * Only a filter SQL decides on its own can be counted, as any other is checked again on each entry read.
     */
    public function countListed(StorageListOptions $options): ?int
    {
        $filterResult = $this->exactFilterOf($options);
        if ($filterResult === null) {
            return null;
        }
        $lookthrough = $options->bounds->lookthroughLimit;
        $query = $this->queryBuilder->buildCount(new ListQuerySpec(
            scope: $options->scope,
            filter: $filterResult,
            limit: $lookthrough > 0
                ? $lookthrough + 1
                : null,
        ));
        return $this->connection
            ->execute(
                $query->sql,
                $query->params,
            )
            ->fetchIntColumn();
    }

    /**
     * Counted only where SQL orders the primary key as its rule would, matching the order the list is read in.
     */
    public function countAhead(
        StorageListOptions $options,
        string $assertion,
    ): ?int {
        $primary = $options->sortKeys[0] ?? null;
        if ($primary === null) {
            return null;
        }
        $boundary = $this->sortKeys->boundaryOf(
            $primary,
            $assertion,
        );
        if ($boundary === null) {
            return null;
        }
        $filterResult = $this->exactFilterOf($options);
        if ($filterResult === null) {
            return null;
        }
        $query = $this->queryBuilder->buildAheadCount(
            new ListQuerySpec(
                scope: $options->scope,
                filter: $filterResult,
                limit: null,
            ),
            $boundary,
        );

        return $this->connection
            ->execute(
                $query->sql,
                $query->params,
            )
            ->fetchIntColumn();
    }

    /**
     * The filter's SQL form when SQL decides it alone, the only kind a count can rely on.
     */
    private function exactFilterOf(StorageListOptions $options): ?SqlFilterResult
    {
        $filterResult = $this->translator->translate($options->filter);

        return $filterResult !== null && $filterResult->isExact
            ? $filterResult
            : null;
    }

    /**
     * The unsorted walk: the translated filter as far as SQL can take it, seeking on by key.
     */
    private function keysetStream(
        StorageListOptions $options,
        ?SqlFilterResult $filterResult,
    ): EntryStream {
        $maxRows = $this->maxRowsFor($options->bounds);
        $batchSize = $maxRows === null
            ? self::FETCH_BATCH_SIZE
            : min($maxRows, self::FETCH_BATCH_SIZE);
        $spec = ListQuerySpec::fromOptions(
            $options,
            $filterResult,
            $batchSize,
            [],
        );

        return EntryStream::positioned(
            $this->generateBatches(
                $this->queryBuilder->build($spec),
                $options,
                $batchSize,
                $spec,
                $maxRows,
            ),
            $filterResult !== null && $filterResult->isExact,
        );
    }

    /**
     * The sorted walk: the translated filter as far as SQL can take it, resuming within a kept window or by position.
     */
    private function sortedStream(
        StorageListOptions $options,
        ?SqlFilterResult $filterResult,
    ): EntryStream {
        return EntryStream::positioned(
            $this->generateSortedBatches(
                ListQuerySpec::fromOptions(
                    $options,
                    $filterResult,
                    null,
                    $this->sortSpecs($options),
                ),
                $options,
                $this->maxRowsFor($options->bounds),
            ),
            $filterResult !== null && $filterResult->isExact,
        );
    }

    /**
     * Rows worth reading at all, or null to walk the whole result.
     */
    private function maxRowsFor(ReadBounds $bounds): ?int
    {
        $ceiling = $bounds->lookthroughLimit > 0
            ? $bounds->lookthroughLimit + 1
            : null;

        $limit = $bounds->limit();
        if ($limit === null) {
            return $ceiling;
        }

        // One past what a slice will hand over, so it can say whether more remain without the caller reading on.
        $sliceRead = $limit + 1;

        return $ceiling === null
            ? $sliceRead
            : min($ceiling, $sliceRead);
    }

    /**
     * Drives a composed AND off its most selective drivable leaf, or null when the fast path does not apply.
     */
    private function tryComposedStreamingQuery(
        ?SqlFilterResult $filterResult,
        StorageListOptions $options,
    ): ?SqlQuery {
        if ($filterResult === null || $filterResult->drivableLeaves === []) {
            return null;
        }

        if (!$options->scope->subtree || $options->sortKeys !== []) {
            return null;
        }

        // A reserved context to skip only arises at the root; fall back so the exclusion lands in a scope branch.
        if ($options->scope->excludedSuffixes !== []) {
            return null;
        }

        $driver = $this->selectDriverLeaf($filterResult->drivableLeaves);

        if ($driver === null) {
            return null;
        }

        // The leaf was chosen for matching fewer rows than the probe cap, so this bound cannot truncate it.
        return $this->queryBuilder->buildStreamingQuery(
            $driver->condition,
            $driver->params,
            ListQuerySpec::fromOptions(
                $options,
                $filterResult,
                self::COMPOSED_DRIVER_PROBE_LIMIT,
                [],
            ),
        );
    }

    /**
     * The drivable leaf with the fewest matches under the probe cap, or null when every leaf is broader than the cap.
     *
     * @param list<SidecarLeaf> $leaves
     */
    private function selectDriverLeaf(array $leaves): ?SidecarLeaf
    {
        $best = null;
        $bestCount = self::COMPOSED_DRIVER_PROBE_LIMIT;

        foreach ($leaves as $leaf) {
            $count = $this->probeLeafSelectivity($leaf);

            if ($count < $bestCount) {
                $best = $leaf;
                $bestCount = $count;
            }

            if ($bestCount === 0) {
                break;
            }
        }

        return $best;
    }

    /**
     * Counts a leaf's matches up to the probe cap via a near-free bounded index scan.
     */
    private function probeLeafSelectivity(SidecarLeaf $leaf): int
    {
        $limit = self::COMPOSED_DRIVER_PROBE_LIMIT;
        $sql = <<<SQL
            SELECT COUNT(*) AS c FROM (
                SELECT 1 FROM entry_attribute_values s WHERE {$leaf->condition} LIMIT {$limit}
            ) probe
            SQL;

        $row = $this->connection
            ->execute(
                $sql,
                $leaf->params,
            )
            ->fetch();
        $count = is_array($row)
            ? ($row['c'] ?? 0)
            : 0;

        return is_numeric($count)
            ? (int) $count
            : 0;
    }

    /**
     * @return list<SortKeySpec>
     */
    private function sortSpecs(StorageListOptions $options): array
    {
        return array_values(array_map(
            $this->sortKeys->specOf(...),
            $options->sortKeys,
        ));
    }

    /**
     * A query that is never resumed, such as the drive off a composed AND's leaf, read as one statement.
     *
     * @return Generator<int, FetchedEntry, mixed, FetchedBatch>
     */
    private function generateSingleBatch(
        SqlQuery $query,
        StorageListOptions $options,
    ): Generator {
        $batch = yield from $this->generateBatch(
            $query,
            $options->bounds->deadline,
            $options->projection,
            $options->bounds->limit(),
        );

        return new FetchedBatch(
            $batch->rows,
            $batch->cursor ?? $options->bounds->resumeAfter(),
            $batch->hasMore,
        );
    }

    /**
     * Walks the result in bounded batches, seeking past the last row read rather than holding one cursor open.
     *
     * @return Generator<int, FetchedEntry, mixed, FetchedBatch>
     */
    private function generateBatches(
        SqlQuery $query,
        StorageListOptions $options,
        int $batchSize,
        ListQuerySpec $spec,
        ?int $maxRows,
    ): Generator {
        $bounds = $options->bounds;
        $cursor = $bounds->resumeAfter();
        $read = 0;

        while (true) {
            $limit = $bounds->limit();
            $remaining = $limit === null
                ? null
                : $limit - $read;
            $batch = yield from $this->generateBatch(
                $query,
                $bounds->deadline,
                $options->projection,
                $remaining,
            );
            $read += $batch->rows;
            $cursor = $batch->cursor ?? $cursor;

            $pageIsFull = $batch->hasMore;
            $resultIsExhausted = $batch->rows < $batchSize;
            $ceilingIsReached = $maxRows !== null && $read >= $maxRows;

            if ($cursor === null || $pageIsFull || $resultIsExhausted || $ceilingIsReached) {
                return new FetchedBatch(
                    $read,
                    $cursor,
                    $batch->hasMore,
                );
            }

            $query = $this->queryBuilder->build($spec->resumingAfter($cursor));
        }
    }

    /**
     * Sorts the list's keys a window at a time and reads its entries by key, resuming within a window the caller kept.
     *
     * @return Generator<int, FetchedEntry, mixed, FetchedBatch>
     */
    private function generateSortedBatches(
        ListQuerySpec $spec,
        StorageListOptions $options,
        ?int $maxRows,
    ): Generator {
        $keepsWindow = $options->bounds->keepsWindow();
        $cursor = $options->bounds->resumeAfter() ?? PageCursor::afterSorted(0);
        $window = $keepsWindow
            ? $cursor->window
            : null;
        $next = $cursor->next;
        $read = 0;

        while (true) {
            if ($window === null || $next >= $window->count()) {
                $window = $this->nextWindow(
                    $spec,
                    $window,
                    $cursor,
                    $keepsWindow || $maxRows === null
                        ? null
                        : $maxRows - $read,
                );
                $next = 0;
            }
            if ($window === null) {
                return new FetchedBatch(
                    $read,
                    $cursor,
                );
            }
            // No more keys are taken than the slice can still use, as each is read as a whole entry.
            $keys = $window->keysFrom(
                $next,
                $maxRows === null
                    ? null
                    : $maxRows - $read,
            );
            $batch = yield from $this->sortedChunk(
                $spec,
                $options,
                $keys,
                $read,
                $keepsWindow
                    ? SortedPositions::within(
                        $window,
                        $keys,
                        $next,
                        $cursor->position,
                    )
                    : SortedPositions::counting($cursor->position),
            );
            $read += $batch->rows;

            if ($batch->hasMore || ($maxRows !== null && $read >= $maxRows)) {
                return new FetchedBatch(
                    $read,
                    self::resumeAfterSlice(
                        $batch,
                        $cursor,
                        $keepsWindow
                            ? $window
                            : null,
                        $next,
                    ),
                    $batch->hasMore,
                );
            }
            $cursor = $batch->cursor ?? $cursor;
            $next += count($keys);
        }
    }

    /**
     * Where the next slice resumes, inside the window this one reached even when it handed nothing over from it.
     */
    private static function resumeAfterSlice(
        FetchedBatch $batch,
        PageCursor $cursor,
        ?SortedWindow $window,
        int $next,
    ): PageCursor {
        if ($batch->cursor !== null) {
            return $batch->cursor;
        }

        // A window sorted only to learn that the list goes on is kept, rather than sorted again by the next slice.
        return $window === null
            ? $cursor
            : PageCursor::afterSorted(
                $cursor->position,
                $window,
                $next,
            );
    }

    /**
     * The window sorted at the cursor once the one before it is read through, or null when the list has no more.
     */
    private function nextWindow(
        ListQuerySpec $spec,
        ?SortedWindow $finished,
        PageCursor $cursor,
        ?int $wanted,
    ): ?SortedWindow {
        if ($finished?->reachesEnd() === true) {
            return null;
        }
        $window = $this->sortedReader->windowAt(
            $spec,
            $cursor->position,
            $wanted,
        );

        // Only statements that disagree about an entry sort the keys just read through again, from the same position.
        $isStalled = $finished !== null && $window->isSameAs($finished);

        return $window->count() === 0 || $isStalled
            ? null
            : $window;
    }

    /**
     * The entries of one run of sorted keys, handed over no further than what is left of the slice.
     *
     * @param list<int> $keys
     * @return Generator<int, FetchedEntry, mixed, FetchedBatch>
     */
    private function sortedChunk(
        ListQuerySpec $spec,
        StorageListOptions $options,
        array $keys,
        int $read,
        SortedPositions $positions,
    ): Generator {
        $limit = $options->bounds->limit();

        return yield from $this->decodedBatch(
            new BatchedRows(
                $this->sortedReader->rowsOf(
                    $spec,
                    $keys,
                ),
                $options->bounds->deadline,
                $limit === null
                    ? null
                    : $limit - $read,
            ),
            $options->projection,
            $positions,
        );
    }

    /**
     * One statement's worth of rows, released as this returns so only one is ever open.
     *
     * @return Generator<int, FetchedEntry, mixed, FetchedBatch>
     */
    private function generateBatch(
        SqlQuery $query,
        ?float $deadline,
        EntryProjection $projection,
        ?int $yieldCap = null,
    ): Generator {
        return yield from $this->decodedBatch(
            new BatchedRows(
                $this->connection->execute(
                    $query->sql,
                    $query->params,
                )->rows(),
                $deadline,
                $yieldCap,
            ),
            $projection,
        );
    }

    /**
     * The rows as entries, each positioned by its key or, in a sorted list, by where the sort placed it.
     *
     * @param ?SortedPositions $positions Where a sorted read's rows sit, or null to position each by its key.
     * @return Generator<int, FetchedEntry, mixed, FetchedBatch>
     */
    private function decodedBatch(
        BatchedRows $rows,
        EntryProjection $projection,
        ?SortedPositions $positions = null,
    ): Generator {
        $allowed = $projection->allowed();

        // Reading runs ahead of handing over, so the cursor comes from the row being yielded, not the one just read.
        $cursor = null;
        $delivered = 0;

        foreach ($this->pairedWithLinks($rows, $projection) as [$row, $links]) {
            $delivered++;
            $cursor = $positions === null
                ? $this->cursorForRow($row) ?? $cursor
                : $positions->after(
                    $row,
                    $delivered,
                );

            if (!is_array($row)) {
                continue;
            }

            yield new FetchedEntry(
                $this->codec->decode(
                    $row,
                    $allowed,
                    $links,
                ),
                $cursor,
            );
        }

        return new FetchedBatch(
            $rows->read(),
            $cursor,
            $rows->hasMore(),
        );
    }

    /**
     * Each row with the links it carries, or with none when this read does not pay for them.
     *
     * @param iterable<int, mixed> $rows
     * @return Generator<int, array{mixed, array<string, list<string>>}>
     */
    private function pairedWithLinks(
        iterable $rows,
        EntryProjection $projection,
    ): Generator {
        if ($this->links->hydrates($projection)) {
            yield from $this->links->hydrating(
                $rows,
                $projection,
            );

            return;
        }

        foreach ($rows as $row) {
            yield [$row, []];
        }
    }

    /**
     * The resume point a row represents, or null when the query did not project the key.
     */
    private function cursorForRow(mixed $row): ?PageCursor
    {
        if (!is_array($row)) {
            return null;
        }

        $key = $row['entry_id'] ?? null;

        return is_int($key) || is_string($key)
            ? PageCursor::afterEntry((int) $key)
            : null;
    }

    /**
     * @param list<Dn> $dns
     * @param array<string, Entry> $found keyed by canonical DN
     *
     * @return list<Entry> those found, in the order of the DNs
     */
    private static function inOrderOf(
        array $dns,
        array $found,
    ): array {
        $entries = [];

        foreach ($dns as $dn) {
            $entry = $found[$dn->normalizedString()] ?? null;

            if ($entry !== null) {
                $entries[] = $entry;
            }
        }

        return $entries;
    }
}
