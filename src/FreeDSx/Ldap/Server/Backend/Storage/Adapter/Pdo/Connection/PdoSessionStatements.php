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
        ];
    }
}
