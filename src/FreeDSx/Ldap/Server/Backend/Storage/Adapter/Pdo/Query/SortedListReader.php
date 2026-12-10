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

use FreeDSx\Ldap\Server\Backend\Storage\Paging\SortedWindow;

use function count;
use function min;

/**
 * Reads a sorted list's keys a window at a time, keeping stored attributes out of the sort.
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
        private KeyedRows $keyedRows,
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
        $keys = $this->keyedRows->keysOf($this->queryBuilder->buildSortedKeys(
            $spec,
            $offset,
            $count,
        ));

        return SortedWindow::of(
            $offset,
            $keys,
            count($keys) < $count,
        );
    }
}
