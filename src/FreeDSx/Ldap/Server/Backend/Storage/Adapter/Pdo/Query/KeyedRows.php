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
use Generator;

use function array_chunk;
use function is_array;
use function is_numeric;

/**
 * Reads a list's keys and then the stored rows of those keys, keeping stored attributes out of the key read.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class KeyedRows
{
    public function __construct(
        private PdoConnection $connection,
        private KeyedQueries $queries,
    ) {}

    /**
     * The keys a query selects, in the order it selects them.
     *
     * @return list<int>
     */
    public function keysOf(SqlQuery $query): array
    {
        $statement = $this->connection->query($query);
        $keys = [];

        while (($key = $statement->fetchIntColumn()) !== null) {
            $keys[] = $key;
        }

        return $keys;
    }

    /**
     * The rows of the keys still listed, in the order of the keys.
     *
     * @param list<int> $keys
     * @param positive-int $atOnce The most rows held in memory.
     * @return Generator<int, array<array-key, mixed>>
     */
    public function rowsOf(
        ListQuerySpec $spec,
        array $keys,
        int $atOnce = KeyedQueries::KEYS_PER_READ,
    ): Generator {
        $chunks = array_chunk(
            $keys,
            $atOnce,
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
     * Whether the rows of a query are better read by their keys, as it would hold all of them in memory at once.
     */
    public function readsKeysFirst(SqlQuery $query): bool
    {
        return $this->connection->runsApart($query);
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
        $statement = $this->connection->query($this->queries->entries(
            $spec,
            $keys,
        ));
        $rows = [];

        foreach ($statement->rows() as $row) {
            if (is_array($row) && is_numeric($row['entry_id'] ?? null)) {
                $rows[(int) $row['entry_id']] = $row;
            }
        }

        return $rows;
    }
}
