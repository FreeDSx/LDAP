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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterTranslatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SidecarLeaf;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedBatch;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedEntry;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use Generator;

use function min;

/**
 * Reads an unsorted list in key order, seeking past the last entry read rather than holding a cursor open.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class UnsortedReads
{
    /**
     * The most matches a composed AND's leaf may have and still drive the read, as counted by a near-free probe.
     */
    private const COMPOSED_DRIVER_PROBE_LIMIT = 128;

    /**
     * Rows a single list statement may transfer before the walk seeks on and issues the next one.
     */
    private const FETCH_BATCH_SIZE = 1000;

    public function __construct(
        private PdoListQueryBuilder $queryBuilder,
        private FilterTranslatorInterface $translator,
        private EntryRows $rows,
        private LeafSelectivity $selectivity,
    ) {}

    /**
     * The list's entries in key order, its filter taken as far as SQL can take it.
     */
    public function stream(StorageListOptions $options): EntryStream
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

        return $this->keysetStream(
            $options,
            $filterResult,
        );
    }

    /**
     * The read for a list no leaf drives, in batches sized to the slice and the lookthrough limit.
     */
    private function keysetStream(
        StorageListOptions $options,
        ?SqlFilterResult $filterResult,
    ): EntryStream {
        $maxRows = $options->bounds->rowsToRead();
        $batchSize = $maxRows === null
            ? self::FETCH_BATCH_SIZE
            : min(
                $maxRows,
                self::FETCH_BATCH_SIZE,
            );
        $spec = ListQuerySpec::fromOptions(
            $options,
            $filterResult,
            $batchSize,
            [],
        );
        $walk = $filterResult !== null && $spec->scope->subtree
            ? $this->selectivity->walkOf(
                $filterResult,
                $batchSize,
            )
            : null;

        return EntryStream::positioned(
            $walk === null
                ? $this->generateBatches(
                    $this->queryBuilder->build($spec),
                    $options,
                    $batchSize,
                    $spec,
                    $maxRows,
                )
                : $this->generateWalkedBatches(
                    $spec,
                    $options,
                    $batchSize,
                    $maxRows,
                    $walk,
                ),
            $filterResult !== null && $filterResult->isExact,
        );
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

        if (!$options->scope->subtree) {
            return null;
        }

        $driver = $this->selectDriverLeaf($filterResult->drivableLeaves);

        if ($driver === null) {
            return null;
        }

        // This bound cannot truncate the leaf, as it was chosen for matching fewer rows than the probe cap.
        return $this->queryBuilder->buildStreamingQuery(
            [$driver],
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
            $count = $this->selectivity->count(
                $leaf,
                self::COMPOSED_DRIVER_PROBE_LIMIT,
            );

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
     * A query that is never resumed, such as the drive off a composed AND's leaf, read as one statement.
     *
     * @return Generator<int, FetchedEntry, mixed, FetchedBatch>
     */
    private function generateSingleBatch(
        SqlQuery $query,
        StorageListOptions $options,
    ): Generator {
        $batch = yield from $this->rows->read(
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
            $batch = yield from $this->rows->read(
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
     * Walks the entries in key order a budget at a time, reading the matches past a stretch too sparse for a batch.
     *
     * @return Generator<int, FetchedEntry, mixed, FetchedBatch>
     */
    private function generateWalkedBatches(
        ListQuerySpec $spec,
        StorageListOptions $options,
        int $batchSize,
        ?int $maxRows,
        EntryWalk $walk,
    ): Generator {
        $bounds = $options->bounds;
        $cursor = $spec->after;
        $read = 0;
        $walking = true;

        while (true) {
            $resumed = $cursor === null
                ? $spec
                : $spec->resumingAfter($cursor);
            $boundary = $walking
                ? $this->selectivity->walkBoundary(
                    $walk,
                    $cursor,
                )
                : null;
            $limit = $bounds->limit();
            $remaining = $limit === null
                ? null
                : $limit - $read;
            $batch = yield from $this->rows->read(
                $walking
                    ? $this->queryBuilder->buildEntryWalk(
                        $walk->leaf,
                        $resumed,
                        $boundary,
                    )
                    : $this->queryBuilder->build($resumed),
                $bounds->deadline,
                $options->projection,
                $remaining,
            );
            $read += $batch->rows;
            $cursor = $batch->cursor ?? $cursor;
            $isFull = $batch->rows >= $batchSize;

            $pageIsFull = $batch->hasMore;
            $ceilingIsReached = $maxRows !== null && $read >= $maxRows;
            $resultIsExhausted = !$isFull && $boundary === null;

            if ($pageIsFull || $ceilingIsReached || $resultIsExhausted) {
                return new FetchedBatch(
                    $read,
                    $cursor,
                    $batch->hasMore,
                );
            }
            $walking = $isFull;

            // A stretch too sparse to fill the batch holds no further match, and the matches past it are read instead.
            if (!$isFull && $boundary !== null) {
                $cursor = PageCursor::afterEntry($boundary);
            }
        }
    }
}
