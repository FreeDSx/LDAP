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

    public function test_it_takes_its_session_statements_from_the_driver(): void
    {
        self::assertSame(
            PdoDriver::Sqlite->defaultSessionStatements(),
            PdoConfig::forSqlite(':memory:')->getSessionStatements(),
        );
    }

    public function test_sqlite_enables_foreign_keys_for_every_session(): void
    {
        self::assertContains(
            'PRAGMA foreign_keys = ON',
            PdoDriver::Sqlite->defaultSessionStatements(),
        );
    }

    public function test_sqlite_maps_the_database_file_for_every_session(): void
    {
        self::assertContains(
            'PRAGMA mmap_size = 268435456',
            PdoDriver::Sqlite->defaultSessionStatements(),
        );
    }

    public function test_sqlite_keeps_temporary_tables_and_indices_in_memory_for_every_session(): void
    {
        self::assertContains(
            'PRAGMA temp_store = MEMORY',
            PdoDriver::Sqlite->defaultSessionStatements(),
        );
    }

    public function test_mysql_bounds_the_join_order_search_for_every_session(): void
    {
        self::assertContains(
            'SET SESSION optimizer_search_depth = 2',
            PdoDriver::Mysql->defaultSessionStatements(),
        );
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
            ->setSessionStatements(['PRAGMA foreign_keys = OFF'])
            ->setSerializeSwooleWrites(false)
            ->setInitializeSchema(false)
            ->setSubstringIndexMode(SubstringIndexMode::None)
            ->setSqliteHeapLimit(1_048_576);

        self::assertSame(
            ['PRAGMA foreign_keys = OFF'],
            $config->getSessionStatements(),
        );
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
}
