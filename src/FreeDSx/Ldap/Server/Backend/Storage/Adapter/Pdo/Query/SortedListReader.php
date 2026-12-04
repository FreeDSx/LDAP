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
use FreeDSx\Ldap\Server\Backend\Storage\Paging\SortedWindow;
use Generator;

use function array_chunk;
use function count;
use function is_array;
use function is_numeric;
use function min;

/**
 * Reads a sorted list as its keys in order and then its entries by key, keeping stored attributes out of the sort.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SortedListReader
{
    /**
     * @param int $keysPerSort The most keys one sort reads and one kept window holds.
     */
    public function __construct(
        private PdoConnection $connection,
        private PdoListQueryBuilder $queryBuilder,
        private int $keysPerSort = 10_000,
    ) {}

    /**
     * The keys following an offset in the sorted list, no more than one sort reads or than are wanted.
     */
    public function windowAt(
        ListQuerySpec $spec,
        int $offset,
        ?int $wanted = null,
    ): SortedWindow {
        $count = $wanted === null
            ? $this->keysPerSort
            : min(
                $this->keysPerSort,
                $wanted,
            );
        $query = $this->queryBuilder->buildSortedKeys(
            $spec,
            $offset,
            $count,
        );
        $statement = $this->connection->execute(
            $query->sql,
            $query->params,
        );
        $keys = [];

        while (($key = $statement->fetchIntColumn()) !== null) {
            $keys[] = $key;
        }

        return SortedWindow::of(
            $offset,
            $keys,
            count($keys) < $count,
        );
    }

    /**
     * The rows of the keys still listed, in the order of the keys.
     *
     * @param list<int> $keys
     * @return Generator<int, array<array-key, mixed>>
     */
    public function rowsOf(
        ListQuerySpec $spec,
        array $keys,
    ): Generator {
        $chunks = array_chunk(
            $keys,
            PdoListQueryBuilder::KEYS_PER_READ,
        );

        foreach ($chunks as $chunk) {
            $byKey = $this->rowsByKey(
                $spec,
                $chunk,
            );

            foreach ($chunk as $key) {
                if (isset($byKey[$key])) {
                    yield $byKey[$key];
                }
            }
        }
    }

    /**
     * Read whole to release the statement before any row is handed over.
     *
     * @param non-empty-list<int> $keys
     * @return array<int, array<array-key, mixed>>
     */
    private function rowsByKey(
        ListQuerySpec $spec,
        array $keys,
    ): array {
        $query = $this->queryBuilder->buildEntriesByKey(
            $spec,
            $keys,
        );
        $statement = $this->connection->execute(
            $query->sql,
            $query->params,
        );
        $rows = [];

        foreach ($statement->rows() as $row) {
            if (is_array($row) && is_numeric($row['entry_id'] ?? null)) {
                $rows[(int) $row['entry_id']] = $row;
            }
        }

        return $rows;
    }
}
