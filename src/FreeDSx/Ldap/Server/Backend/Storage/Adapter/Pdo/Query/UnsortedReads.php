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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterTranslatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SidecarLeaf;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedBatch;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedEntry;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use Generator;

use function is_array;
use function is_numeric;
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
        private PdoConnection $connection,
        private PdoListQueryBuilder $queryBuilder,
        private FilterTranslatorInterface $translator,
        private EntryRows $rows,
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

        // A reserved context to skip only arises at the root; fall back so the exclusion lands in a scope branch.
        if ($options->scope->excludedSuffixes !== []) {
            return null;
        }

        $driver = $this->selectDriverLeaf($filterResult->drivableLeaves);

        if ($driver === null) {
            return null;
        }

        // This bound cannot truncate the leaf, as it was chosen for matching fewer rows than the probe cap.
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
}
