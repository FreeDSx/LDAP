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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoSessionStatements;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use PHPUnit\Framework\TestCase;

final class PdoSessionStatementsTest extends TestCase
{
    public function test_sqlite_runs_the_default_tuning_then_the_settings_the_storage_depends_on(): void
    {
        self::assertSame(
            [
                'PRAGMA busy_timeout = 5000',
                'PRAGMA synchronous = FULL',
                'PRAGMA mmap_size = 268435456',
                'PRAGMA journal_mode = WAL',
                'PRAGMA wal_autocheckpoint = 0',
                'PRAGMA journal_size_limit = 0',
                'PRAGMA foreign_keys = ON',
                'PRAGMA temp_store = MEMORY',
            ],
            (new PdoSessionStatements(PdoConfig::forSqlite(':memory:')))->all(),
        );
    }

    public function test_sqlite_runs_the_configured_tuning(): void
    {
        $config = PdoConfig::forSqlite(':memory:')
            ->setSqliteBusyTimeout(1234)
            ->setSqliteMmapSize(0)
            ->setSqliteDurableCommits(false)
            ->setSqliteHeapLimit(67_108_864);

        self::assertSame(
            [
                'PRAGMA busy_timeout = 1234',
                'PRAGMA synchronous = NORMAL',
                'PRAGMA mmap_size = 0',
                'PRAGMA journal_mode = WAL',
                'PRAGMA wal_autocheckpoint = 0',
                'PRAGMA journal_size_limit = 0',
                'PRAGMA foreign_keys = ON',
                'PRAGMA temp_store = MEMORY',
                'PRAGMA hard_heap_limit = 67108864',
            ],
            (new PdoSessionStatements($config))->all(),
        );
    }

    public function test_mysql_runs_only_the_settings_the_storage_depends_on(): void
    {
        self::assertSame(
            [
                'SET NAMES utf8mb4',
                "SET time_zone = '+00:00' /*M!110602 , SESSION innodb_snapshot_isolation = OFF */",
                "SET SESSION sql_mode = CONCAT(@@SESSION.sql_mode, ',STRICT_TRANS_TABLES')",
                'SET SESSION optimizer_search_depth = 2',
                'SET SESSION /*M! max_recursive_iterations = 8192 */ /*!80003 cte_max_recursion_depth = 8192 */',
                'SET SESSION innodb_lock_wait_timeout = 10, SESSION lock_wait_timeout = 10',
            ],
            (new PdoSessionStatements($this->mysqlConfig()))->all(),
        );
    }

    public function test_mysql_waits_for_a_lock_for_less_than_the_read_timeout(): void
    {
        self::assertSame(
            [
                'SET SESSION innodb_lock_wait_timeout = 10, SESSION lock_wait_timeout = 10',
                'SET SESSION innodb_lock_wait_timeout = 10, SESSION lock_wait_timeout = 10',
                'SET SESSION innodb_lock_wait_timeout = 9, SESSION lock_wait_timeout = 9',
                'SET SESSION innodb_lock_wait_timeout = 1, SESSION lock_wait_timeout = 1',
            ],
            [
                $this->lockWaitWith(null),
                $this->lockWaitWith(12),
                $this->lockWaitWith(11),
                $this->lockWaitWith(3),
            ],
        );
    }

    /**
     * @param int<3, max>|null $readTimeout
     */
    private function lockWaitWith(?int $readTimeout): string
    {
        $config = $this->mysqlConfig()->setMysqlReadTimeout($readTimeout);
        $statements = (new PdoSessionStatements($config))->all();

        return (string) end($statements);
    }

    private function mysqlConfig(): PdoConfig
    {
        return PdoConfig::forMysql(
            'mysql:host=localhost;dbname=ldap',
            'user',
            'secret',
        );
    }
}
