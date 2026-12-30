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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config\Storage;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\Config\Storage\StorageType;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;
use PDO;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class PdoConfigTest extends TestCase
{
    public function test_its_type_is_pdo(): void
    {
        self::assertSame(
            StorageType::Pdo,
            PdoConfig::forSqlite(':memory:')->type(),
        );
    }

    public function test_sqlite_carries_the_sqlite_driver(): void
    {
        self::assertSame(
            PdoDriver::Sqlite,
            PdoConfig::forSqlite(':memory:')->getDriver(),
        );
    }

    public function test_sqlite_prefixes_the_path_into_a_dsn(): void
    {
        self::assertSame(
            'sqlite:/var/lib/ldap.sqlite',
            PdoConfig::forSqlite('/var/lib/ldap.sqlite')->getDsn(),
        );
    }

    public function test_sqlite_needs_no_credentials(): void
    {
        $config = PdoConfig::forSqlite(':memory:');

        self::assertNull($config->getUsername());
        self::assertNull($config->getPassword());
    }

    public function test_mysql_carries_the_mysql_driver_and_credentials(): void
    {
        $config = PdoConfig::forMysql(
            'mysql:host=localhost;dbname=ldap',
            'user',
            'secret',
        );

        self::assertSame(
            PdoDriver::Mysql,
            $config->getDriver(),
        );
        self::assertSame(
            'mysql:host=localhost;dbname=ldap',
            $config->getDsn(),
        );
        self::assertSame(
            'user',
            $config->getUsername(),
        );
        self::assertSame(
            'secret',
            $config->getPassword(),
        );
    }

    public function test_sqlite_waits_five_seconds_on_a_lock_by_default(): void
    {
        self::assertSame(
            5000,
            PdoConfig::forSqlite(':memory:')->getSqliteBusyTimeout(),
        );
    }

    public function test_sqlite_maps_256_mib_of_the_database_file_by_default(): void
    {
        self::assertSame(
            268_435_456,
            PdoConfig::forSqlite(':memory:')->getSqliteMmapSize(),
        );
    }

    public function test_sqlite_flushes_every_commit_by_default(): void
    {
        self::assertTrue(PdoConfig::forSqlite(':memory:')->getSqliteDurableCommits());
    }

    public function test_it_takes_its_pdo_options_from_the_driver(): void
    {
        self::assertSame(
            [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION],
            PdoConfig::forSqlite(':memory:')->getPdoOptions(),
        );
    }

    public function test_sqlite_serializes_writes_by_default(): void
    {
        self::assertTrue(PdoConfig::forSqlite(':memory:')->getSerializeSwooleWrites());
    }

    public function test_mysql_does_not_serialize_writes_by_default(): void
    {
        $config = PdoConfig::forMysql(
            'mysql:host=localhost;dbname=ldap',
            'user',
            'secret',
        );

        self::assertFalse($config->getSerializeSwooleWrites());
    }

    public function test_it_initializes_the_schema_by_default(): void
    {
        self::assertTrue(PdoConfig::forSqlite(':memory:')->getInitializeSchema());
    }

    public function test_its_substring_index_mode_defaults_to_auto(): void
    {
        self::assertSame(
            SubstringIndexMode::Auto,
            PdoConfig::forSqlite(':memory:')->getSubstringIndexMode(),
        );
    }

    public function test_it_sets_no_sqlite_heap_limit_by_default(): void
    {
        self::assertNull(PdoConfig::forSqlite(':memory:')->getSqliteHeapLimit());
    }

    public function test_the_setters_override_the_driver_defaults(): void
    {
        $config = PdoConfig::forSqlite(':memory:')
            ->setSerializeSwooleWrites(false)
            ->setInitializeSchema(false)
            ->setSubstringIndexMode(SubstringIndexMode::None)
            ->setSqliteHeapLimit(1_048_576)
            ->setSqliteBusyTimeout(0)
            ->setSqliteMmapSize(0)
            ->setSqliteDurableCommits(false);

        self::assertFalse($config->getSerializeSwooleWrites());
        self::assertFalse($config->getInitializeSchema());
        self::assertSame(
            SubstringIndexMode::None,
            $config->getSubstringIndexMode(),
        );
        self::assertSame(
            1_048_576,
            $config->getSqliteHeapLimit(),
        );
        self::assertSame(
            0,
            $config->getSqliteBusyTimeout(),
        );
        self::assertSame(
            0,
            $config->getSqliteMmapSize(),
        );
        self::assertFalse($config->getSqliteDurableCommits());
    }

    public function test_a_negative_sqlite_busy_timeout_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        // @phpstan-ignore argument.type
        PdoConfig::forSqlite(':memory:')->setSqliteBusyTimeout(-1);
    }

    public function test_a_negative_sqlite_memory_map_size_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        // @phpstan-ignore argument.type
        PdoConfig::forSqlite(':memory:')->setSqliteMmapSize(-1);
    }

    public function test_a_busy_timeout_is_refused_for_mysql(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->mysqlConfig()->setSqliteBusyTimeout(1000);
    }

    public function test_a_memory_map_size_is_refused_for_mysql(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->mysqlConfig()->setSqliteMmapSize(0);
    }

    public function test_durable_commits_are_refused_for_mysql(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->mysqlConfig()->setSqliteDurableCommits(true);
    }

    public function test_mysql_is_given_15_seconds_to_answer_by_default(): void
    {
        self::assertSame(
            15,
            $this->mysqlConfig()->getMysqlReadTimeout(),
        );
    }

    public function test_the_mysql_read_timeout_can_be_changed_or_left_to_php(): void
    {
        self::assertSame(
            [3, null],
            [
                $this->mysqlConfig()->setMysqlReadTimeout(3)->getMysqlReadTimeout(),
                $this->mysqlConfig()->setMysqlReadTimeout(null)->getMysqlReadTimeout(),
            ],
        );
    }

    public function test_a_mysql_read_timeout_below_three_seconds_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        // @phpstan-ignore argument.type
        $this->mysqlConfig()->setMysqlReadTimeout(2);
    }

    public function test_a_read_timeout_is_refused_for_sqlite(): void
    {
        $this->expectException(InvalidArgumentException::class);

        PdoConfig::forSqlite(':memory:')->setMysqlReadTimeout(15);
    }

    public function test_a_sqlite_heap_limit_of_zero_bytes_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        // @phpstan-ignore argument.type
        PdoConfig::forSqlite(':memory:')->setSqliteHeapLimit(0);
    }

    public function test_a_negative_sqlite_heap_limit_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        // @phpstan-ignore argument.type
        PdoConfig::forSqlite(':memory:')->setSqliteHeapLimit(-1);
    }

    public function test_a_heap_limit_is_refused_for_mysql(): void
    {
        $this->expectException(InvalidArgumentException::class);

        PdoConfig::forMysql(
            'mysql:host=localhost;dbname=ldap',
            'user',
            'secret',
        )->setSqliteHeapLimit(1_048_576);
    }

    public function test_mysql_accepts_clearing_the_heap_limit(): void
    {
        self::assertNull(PdoConfig::forMysql(
            'mysql:host=localhost;dbname=ldap',
            'user',
            'secret',
        )->setSqliteHeapLimit(null)->getSqliteHeapLimit());
    }

    public function test_a_file_backed_sqlite_database_is_multi_process_safe(): void
    {
        self::assertTrue(PdoConfig::forSqlite('/var/lib/ldap.sqlite')->isMultiProcessSafe());
    }

    public function test_mysql_is_multi_process_safe(): void
    {
        self::assertTrue(
            PdoConfig::forMysql(
                'mysql:host=localhost;dbname=ldap',
                'user',
                'secret',
            )->isMultiProcessSafe(),
        );
    }

    public function test_a_sqlite_connection_holds_the_database_file_and_its_write_ahead_log(): void
    {
        self::assertSame(
            2,
            PdoConfig::forSqlite('/var/lib/ldap.sqlite')->descriptorsPerConnection(),
        );
    }

    public function test_a_mysql_connection_holds_one_network_socket(): void
    {
        self::assertSame(
            1,
            PdoConfig::forMysql(
                'mysql:host=localhost;dbname=ldap',
                'user',
                'secret',
            )->descriptorsPerConnection(),
        );
    }

    #[DataProvider('connectionBoundSqliteDsnProvider')]
    public function test_a_sqlite_database_only_its_connection_holds_is_not_multi_process_safe(string $path): void
    {
        self::assertFalse(PdoConfig::forSqlite($path)->isMultiProcessSafe());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function connectionBoundSqliteDsnProvider(): iterable
    {
        yield 'the bare in-memory path' => [':memory:'];
        yield 'mixed case, since a DSN is not case sensitive here' => [':MEMORY:'];
        yield 'a shared cache URI' => ['file:ldap?mode=memory&cache=shared'];
        yield 'mixed case on the URI parameter' => ['file:ldap?mode=MEMORY'];
        yield 'an empty path, which opens a private temporary file' => [''];
        yield 'the in-memory VFS' => ['file:/ldap?vfs=memdb'];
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
