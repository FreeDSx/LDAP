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

namespace FreeDSx\Ldap\Server\Metrics\Store;

use Swoole\Table;

use function is_int;
use function substr;

/**
 * Holds the metric values in shared memory so every worker of a pool records into one set of totals.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SwooleTableMetricsStore implements MetricsStoreInterface
{
    private const COLUMN = 'v';

    /**
     * Keys are truncated past this, which would silently merge two values into one.
     */
    private const MAX_KEY_LENGTH = 63;

    /**
     * @var Table<array{v: int}>
     */
    private readonly Table $table;

    /**
     * Must be built before the pool forks, for every worker to share the one mapping.
     */
    public function __construct(int $rows = 4096)
    {
        /** @var Table<array{v: int}> $table */
        $table = new Table($rows);
        $table->column(
            self::COLUMN,
            Table::TYPE_INT,
            8,
        );
        $table->create();

        $this->table = $table;
    }

    public function add(
        string $key,
        int $amount,
    ): void {
        $this->table->incr(
            $this->boundedKey($key),
            self::COLUMN,
            $amount,
        );
    }

    public function set(
        string $key,
        int $value,
    ): void {
        $this->table->set(
            $this->boundedKey($key),
            [self::COLUMN => $value],
        );
    }

    public function get(string $key): int
    {
        $value = $this->table->get(
            $this->boundedKey($key),
            self::COLUMN,
        );

        return is_int($value)
            ? $value
            : 0;
    }

    public function remove(string $key): void
    {
        $this->table->del($this->boundedKey($key));
    }

    public function rows(): array
    {
        $rows = [];

        foreach ($this->table as $key => $row) {
            $rows[(string) $key] = $row[self::COLUMN];
        }

        return $rows;
    }

    /**
     * Keeps a key within what the table stores verbatim, since a longer one is truncated without warning.
     */
    private function boundedKey(string $key): string
    {
        return substr(
            $key,
            0,
            self::MAX_KEY_LENGTH,
        );
    }
}
