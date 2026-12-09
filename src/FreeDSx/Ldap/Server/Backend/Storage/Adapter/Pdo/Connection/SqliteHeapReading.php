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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection;

/**
 * The SQLite memory settings the first connection reported, read once when the storage starts.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SqliteHeapReading
{
    private SqliteHeap $heap;

    public function __construct()
    {
        $this->heap = new SqliteHeap(
            0,
            true,
            0,
        );
    }

    public function record(SqliteHeap $heap): void
    {
        $this->heap = $heap;
    }

    public function heap(): SqliteHeap
    {
        return $this->heap;
    }
}
