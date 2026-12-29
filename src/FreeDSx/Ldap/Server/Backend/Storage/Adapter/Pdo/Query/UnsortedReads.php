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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\NamingContext\NamingContextScope;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterTranslatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SidecarLeaf;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedBatch;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedEntry;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use Generator;

use function count;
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
     * A composite driver probed for selectivity leads the read only when it matches fewer rows than this.
     */
    private const COMPOSED_DRIVER_PROBE_LIMIT = 128;

    /**
     * Rows a single list statement may transfer before the walk seeks on and issues the next one.
     */
    private const FETCH_BATCH_SIZE = 1000;

    /**
     * Any of the entries held in memory at once can have a large value.
     */
    private const MATCHES_AT_ONCE = 64;

    /**
     * @param int $keysPerWalk The most keys one walk of a subtree's parent links reads.
     */
    public function __construct(
        private UnsortedListQueries $queries,
        private EntryWalkQueries $walks,
        private FilterTranslatorInterface $translator,
        private EntryRows $rows,
        private FilterSelectivity $selectivity,
        private KeyedRows $keyedRows,
        private int $keysPerWalk = 10_000,
    ) {}

    /**
     * The list's entries in key order, its filter taken as far as SQL can take it.
     */
    public function stream(
        StorageListOptions $options,
        ?NamingContextScope $namingContext = null,
    ): EntryStream {
        $filterResult = $this->filterForScope(
            $options,
            $namingContext,
        );

        // A composed filter with a narrow driver streams off it; PHP re-evaluates the full filter.
        $composed = $this->tryComposedStreamingQuery(
            $filterResult,
            $options,
            $namingContext,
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
            $namingContext,
        );
    }

    private function filterForScope(
        StorageListOptions $options,
        ?NamingContextScope $namingContext,
    ): ?SqlFilterResult {
        $filter = $this->translator->translate(
            $options->filter,
            $namingContext?->key,
        );
        $checksEachMatch = self::checksScopeOfEachMatch(
            $options->scope,
            $namingContext,
        );
        if ($filter === null || !$checksEachMatch) {
            return $filter;
        }
        if ($filter->sidecarCondition === null) {
            return $this->withoutBroadSeeks(
                $filter,
                $namingContext,
            );
        }

        $takesLong = $this->selectivity->takesLong(
            $filter,
            $namingContext?->key,
        );

        return $takesLong
            ? $filter->asBroad()
            : $filter;
    }

    /**
     * A broad OR arm can revisit every match outside the subtree on each page.
     */
    private function withoutBroadSeeks(
        SqlFilterResult $filter,
        ?NamingContextScope $namingContext,
    ): SqlFilterResult {
        if (!$this->queries->seeksEach($filter)) {
            return $filter;
        }
        $matches = $this->selectivity->countTogether(
            $filter->sidecarSeeks,
            self::COMPOSED_DRIVER_PROBE_LIMIT,
            $namingContext?->key,
        );

        return $matches < self::COMPOSED_DRIVER_PROBE_LIMIT
            ? $filter
            : $filter->withoutSeeks();
    }

    private static function checksScopeOfEachMatch(
        ListScope $scope,
        ?NamingContextScope $namingContext,
    ): bool {
        return $scope->subtree
            && $namingContext?->wholeContext !== true
            && (!$scope->baseDn->isRootDse() || $scope->excludedSuffixes !== []);
    }

    /**
     * The read for a list no driver leads, in batches sized to the slice and the lookthrough limit.
     */
    private function keysetStream(
        StorageListOptions $options,
        ?SqlFilterResult $filterResult,
        ?NamingContextScope $namingContext,
    ): EntryStream {
        $exact = $filterResult?->isExact === true;
        if ($exact) {
            $options = $options->forMatches();
        }

        $maxRows = $options->bounds->rowsToRead();
        $batchSize = self::batchSize($maxRows);
        $spec = ListQuerySpec::fromOptions(
            $options,
            $filterResult,
            $exact
                ? $options->bounds->firstBatchSize($batchSize)
                : $batchSize,
            [],
            $namingContext,
        );

        if ($this->queries->walksParentLinks($spec)) {
            return EntryStream::positioned(
                $this->generateKeyedBatches(
                    $spec,
                    $options,
                    $maxRows,
                ),
                false,
            );
        }
        $walk = $filterResult !== null && $spec->scope->subtree
            ? $this->selectivity->walkOf(
                $filterResult,
                $batchSize,
            )
            : null;

        return EntryStream::positioned(
            $walk === null
                ? $this->generateBatches(
                    $spec,
                    $options,
                    $maxRows,
                )
                : $this->generateWalkedBatches(
                    $spec,
                    $options,
                    $maxRows,
                    $walk,
                ),
            $exact,
        );
    }

    /**
     * Drives a composed AND off its narrowest driver, a leaf or an OR of leaves, or null when no driver is narrow.
     */
    private function tryComposedStreamingQuery(
        ?SqlFilterResult $filterResult,
        StorageListOptions $options,
        ?NamingContextScope $namingContext,
    ): ?SqlQuery {
        if ($filterResult === null || !$options->scope->subtree) {
            return null;
        }
        $driver = $this->selectDriver(
            $filterResult->shape->drivers(),
            $namingContext?->key,
        );

        if ($driver === null) {
            return null;
        }

        // This bound cannot truncate the driver, as it was chosen for matching fewer rows than the probe cap.
        return $this->queries->streaming(
            $driver,
            ListQuerySpec::fromOptions(
                $options,
                $filterResult,
                self::COMPOSED_DRIVER_PROBE_LIMIT,
                [],
                $namingContext,
            ),
        );
    }

    /**
     * The driver with the fewest matches in the context under the probe cap, or null when every driver is broader.
     *
     * @param list<non-empty-list<SidecarLeaf>> $drivers
     *
     * @return ?non-empty-list<SidecarLeaf>
     */
    private function selectDriver(
        array $drivers,
        ?int $namingContextId,
    ): ?array {
        $best = null;
        $bestCount = self::COMPOSED_DRIVER_PROBE_LIMIT;

        foreach ($drivers as $leaves) {
            // An OR is held to the seek cap, as each leaf is a term of one compound select and a probe of its own.
            if (count($leaves) > UnsortedListQueries::MAX_SEEKS) {
                continue;
            }
            $count = $this->selectivity->countTogether(
                $leaves,
                $bestCount,
                $namingContextId,
            );

            if ($count < $bestCount) {
                $best = $leaves;
                $bestCount = $count;
            }

            if ($bestCount === 0) {
                break;
            }
        }

        return $best;
    }

    /**
     * A query that is never resumed, such as the drive off a composed AND's driver, read as one statement.
     *
     * @return Generator<int, FetchedEntry, mixed, FetchedBatch>
     */
    private function generateSingleBatch(
        SqlQuery $query,
        StorageListOptions $options,
    ): Generator {
        $batch = yield from $this->rows->read(
            $query,
            $options->bounds,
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
        ListQuerySpec $spec,
        StorageListOptions $options,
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
            $batch = yield from $this->generateMatches(
                $spec,
                $options,
                $remaining,
            );
            $read += $batch->rows;
            $cursor = $batch->cursor ?? $cursor;

            $pageIsFull = $batch->hasMore;
            $resultIsExhausted = $batch->rows < $spec->limit;
            $ceilingIsReached = $maxRows !== null && $read >= $maxRows;

            if ($cursor === null || $pageIsFull || $resultIsExhausted || $ceilingIsReached) {
                return new FetchedBatch(
                    $read,
                    $cursor,
                    $batch->hasMore,
                );
            }

            $spec = $spec->resumingAfter(
                $cursor,
                self::batchSize(
                    $maxRows,
                    $read,
                ),
            );
        }
    }

    /**
     * One batch of the matches, their keys read first when a single query for them would hold them all in memory.
     *
     * @return Generator<int, FetchedEntry, mixed, FetchedBatch>
     */
    private function generateMatches(
        ListQuerySpec $spec,
        StorageListOptions $options,
        ?int $cap,
    ): Generator {
        $query = $this->queries->entries($spec);
        if (!$this->keyedRows->readsKeysFirst($query)) {
            return yield from $this->rows->read(
                $query,
                $options->bounds,
                $options->projection,
                $cap,
            );
        }

        return yield from $this->rows->decodeKeyed(
            new BatchedRows(
                $this->rowsByKey(
                    $spec,
                    $spec->limit ?? self::FETCH_BATCH_SIZE,
                ),
                $options->bounds,
                $cap,
            ),
            $options->projection,
        );
    }

    /**
     * As many rows as wanted unless the matches run out, even when some are gone once their keys were read.
     *
     * @return Generator<int, array<array-key, mixed>>
     */
    private function rowsByKey(
        ListQuerySpec $spec,
        int $wanted,
    ): Generator {
        while ($wanted > 0) {
            $keys = $this->keyedRows->keysOf($this->queries->keys(
                $spec,
                $wanted,
            ));
            $resultIsExhausted = count($keys) < $wanted;
            $rows = $this->keyedRows->rowsOf(
                $spec,
                $keys,
                self::MATCHES_AT_ONCE,
            );

            foreach ($rows as $row) {
                $wanted--;

                yield $row;
            }

            if ($resultIsExhausted) {
                return;
            }
            $spec = $spec->resumingAfter(PageCursor::afterEntry($keys[count($keys) - 1]));
        }
    }

    /**
     * Walks the subtree's parent links for a run of keys at a time, then reads the entries of those keys.
     *
     * @return Generator<int, FetchedEntry, mixed, FetchedBatch>
     */
    private function generateKeyedBatches(
        ListQuerySpec $spec,
        StorageListOptions $options,
        ?int $maxRows,
    ): Generator {
        $bounds = $options->bounds;
        $cursor = $spec->after;
        $read = 0;

        while (true) {
            $wanted = $maxRows === null
                ? $this->keysPerWalk
                : min(
                    $this->keysPerWalk,
                    $maxRows - $read,
                );
            $keys = $this->keyedRows->keysOf($this->queries->keys(
                $cursor === null
                    ? $spec
                    : $spec->resumingAfter($cursor),
                $wanted,
            ));
            $limit = $bounds->limit();
            $batch = yield from $this->rows->decodeKeyed(
                new BatchedRows(
                    $this->keyedRows->rowsOf(
                        $spec,
                        $keys,
                    ),
                    $bounds,
                    $limit === null
                        ? null
                        : $limit - $read,
                ),
                $options->projection,
            );
            $read += $batch->rows;

            $pageIsFull = $batch->hasMore;
            $resultIsExhausted = count($keys) < $wanted;
            $ceilingIsReached = $maxRows !== null && $read >= $maxRows;

            if ($pageIsFull || $resultIsExhausted || $ceilingIsReached) {
                return new FetchedBatch(
                    $read,
                    $batch->cursor ?? $cursor,
                    $batch->hasMore,
                );
            }
            // Keys whose entries left the subtree after the walk are passed over along with the rest.
            $cursor = PageCursor::afterEntry($keys[count($keys) - 1]);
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
                : $spec->resumingAfter(
                    $cursor,
                    self::batchSize(
                        $maxRows,
                        $read,
                    ),
                );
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
            $batch = $walking
                ? yield from $this->rows->read(
                    $this->walks->entries(
                        $walk->check,
                        $resumed,
                        $boundary,
                    ),
                    $bounds,
                    $options->projection,
                    $remaining,
                )
                : yield from $this->generateMatches(
                    $resumed,
                    $options,
                    $remaining,
                );
            $read += $batch->rows;
            $cursor = $batch->cursor ?? $cursor;
            $isFull = $batch->rows >= $resumed->limit;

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

    private static function batchSize(
        ?int $maxRows,
        int $read = 0,
    ): int {
        return $maxRows === null
            ? self::FETCH_BATCH_SIZE
            : min(
                $maxRows - $read,
                self::FETCH_BATCH_SIZE,
            );
    }
}
