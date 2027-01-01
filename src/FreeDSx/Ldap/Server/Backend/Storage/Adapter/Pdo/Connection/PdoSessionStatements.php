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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;

/**
 * The statements each new connection runs to put it in the state the storage expects.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PdoSessionStatements
{
    /**
     * The most seconds a statement waits for a lock on a row or a table.
     */
    private const MYSQL_LOCK_WAIT = 10;

    /**
     * The database can end a wait up to a second late.
     */
    private const MYSQL_LOCK_WAIT_MARGIN = 2;

    public function __construct(private PdoConfig $config) {}

    /**
     * @return list<string>
     */
    public function all(): array
    {
        return match ($this->config->getDriver()) {
            PdoDriver::Sqlite => $this->sqlite(),
            PdoDriver::Mysql => $this->mysql(),
        };
    }

    /**
     * The busy timeout comes first so the switch to write-ahead logging waits on a lock instead of failing.
     *
     * @return list<string>
     */
    private function sqlite(): array
    {
        $heapLimit = $this->config->getSqliteHeapLimit();

        return [
            'PRAGMA busy_timeout = ' . $this->config->getSqliteBusyTimeout(),
            'PRAGMA synchronous = ' . ($this->config->getSqliteDurableCommits() ? 'FULL' : 'NORMAL'),
            'PRAGMA mmap_size = ' . $this->config->getSqliteMmapSize(),
            'PRAGMA journal_mode = WAL',
            // The storage cleans up the log itself.
            'PRAGMA wal_autocheckpoint = 0',
            'PRAGMA journal_size_limit = 0',
            'PRAGMA foreign_keys = ON',
            'PRAGMA temp_store = MEMORY',
            // SQLite only ever lowers this limit of the whole process, and repeating it changes nothing.
            ...($heapLimit === null ? [] : ['PRAGMA hard_heap_limit = ' . $heapLimit]),
        ];
    }

    /**
     * @return list<string>
     */
    private function mysql(): array
    {
        return [
            'SET NAMES utf8mb4',
            // Newer MariaDB versions otherwise fail a write to any row changed since the transaction's first read.
            "SET time_zone = '+00:00' /*M!110602 , SESSION innodb_snapshot_isolation = OFF */",
            // Without strict mode an overlong value is truncated and the write still reports success.
            "SET SESSION sql_mode = CONCAT(@@SESSION.sql_mode, ',STRICT_TRANS_TABLES')",
            // A shallow join-order search keeps a filter with many terms from taking minutes to plan.
            'SET SESSION optimizer_search_depth = 2',
            // A tree can be deeper than the default limit, past which MariaDB leaves entries out without an error.
            sprintf(
                'SET SESSION /*M! max_recursive_iterations = %1$d */ /*!80003 cte_max_recursion_depth = %1$d */',
                Dn::MAX_LENGTH,
            ),
            sprintf(
                'SET SESSION innodb_lock_wait_timeout = %1$d, SESSION lock_wait_timeout = %1$d',
                $this->mysqlLockWait(),
            ),
        ];
    }

    /**
     * A wait longer than the read timeout would cost the connection and go on in the database.
     */
    private function mysqlLockWait(): int
    {
        $readTimeout = $this->config->getMysqlReadTimeout();

        return $readTimeout === null
            ? self::MYSQL_LOCK_WAIT
            : min(
                self::MYSQL_LOCK_WAIT,
                $readTimeout - self::MYSQL_LOCK_WAIT_MARGIN,
            );
    }
}
