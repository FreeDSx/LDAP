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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config;

use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\Storage\InMemoryStorageConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use PHPUnit\Framework\TestCase;

final class DatabaseConfigTest extends TestCase
{
    public function test_it_keeps_the_storage_it_was_given(): void
    {
        $storage = PdoConfig::forSqlite(':memory:');

        self::assertSame(
            $storage,
            (new DatabaseConfig($storage))->getStorageConfig(),
        );
    }

    public function test_a_sqlite_database_is_stored_in_the_file_at_the_given_path(): void
    {
        self::assertEquals(
            PdoConfig::forSqlite('/var/lib/ldap.sqlite'),
            DatabaseConfig::forSqlite('/var/lib/ldap.sqlite')->getStorageConfig(),
        );
    }

    public function test_a_mysql_database_is_stored_on_the_server_the_dsn_names(): void
    {
        self::assertEquals(
            PdoConfig::forMysql(
                'mysql:host=localhost;dbname=ldap',
                'ldap',
                'secret',
            ),
            DatabaseConfig::forMysql(
                'mysql:host=localhost;dbname=ldap',
                'ldap',
                'secret',
            )->getStorageConfig(),
        );
    }

    public function test_an_in_memory_database_is_held_in_the_process(): void
    {
        self::assertInstanceOf(
            InMemoryStorageConfig::class,
            DatabaseConfig::inMemory()->getStorageConfig(),
        );
    }

    public function test_it_can_set_another_storage(): void
    {
        $storage = PdoConfig::forSqlite(':memory:');
        $subject = new DatabaseConfig(new InMemoryStorageConfig());

        $subject->setStorageConfig($storage);

        self::assertSame(
            $storage,
            $subject->getStorageConfig(),
        );
    }
}
