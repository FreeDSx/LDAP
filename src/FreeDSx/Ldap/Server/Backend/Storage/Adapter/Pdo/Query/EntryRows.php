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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\EntryLinks;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\EntryRowCodec;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedBatch;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedEntry;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ReadBounds;
use Generator;

use function is_array;
use function is_int;
use function is_string;

/**
 * Runs a list statement and hands its rows over as entries, each with the cursor a read resumes after.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class EntryRows
{
    public function __construct(
        private PdoConnection $connection,
        private EntryRowCodec $codec,
        private EntryLinks $links,
    ) {}

    /**
     * One statement's worth of rows, released as this returns so only one is ever open.
     *
     * @return Generator<int, FetchedEntry, mixed, FetchedBatch>
     */
    public function read(
        SqlQuery $query,
        ReadBounds $bounds,
        EntryProjection $projection,
        ?int $yieldCap = null,
    ): Generator {
        return yield from $this->decodeKeyed(
            new BatchedRows(
                $this->connection->execute(
                    $query->sql,
                    $query->params,
                )->rows(),
                $bounds,
                $yieldCap,
            ),
            $projection,
        );
    }

    /**
     * Rows in key order as entries, each positioned by its key.
     *
     * @return Generator<int, FetchedEntry, mixed, FetchedBatch>
     */
    public function decodeKeyed(
        BatchedRows $rows,
        EntryProjection $projection,
    ): Generator {
        return yield from $this->entriesOf(
            $rows,
            $projection,
            null,
        );
    }

    /**
     * The rows of a sorted read as entries, each positioned where the sort placed it.
     *
     * @return Generator<int, FetchedEntry, mixed, FetchedBatch>
     */
    public function decodeSorted(
        BatchedRows $rows,
        EntryProjection $projection,
        SortedPositions $positions,
    ): Generator {
        return yield from $this->entriesOf(
            $rows,
            $projection,
            $positions,
        );
    }

    /**
     * The rows as entries, each positioned by its key or, in a sorted list, by where the sort placed it.
     *
     * @param ?SortedPositions $positions Where a sorted read's rows sit, or null to position each by its key.
     * @return Generator<int, FetchedEntry, mixed, FetchedBatch>
     */
    private function entriesOf(
        BatchedRows $rows,
        EntryProjection $projection,
        ?SortedPositions $positions,
    ): Generator {
        $allowed = $projection->allowed();

        // The cursor comes from the row being yielded, not the one just read, as reading runs ahead of handing over.
        $cursor = null;
        $delivered = 0;
        $paired = $this->pairedWithLinks(
            $rows,
            $projection,
        );

        foreach ($paired as [$row, $links]) {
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
}
