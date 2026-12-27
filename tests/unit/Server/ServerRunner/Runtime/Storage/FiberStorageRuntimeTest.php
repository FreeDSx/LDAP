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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Runtime\Storage;

use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\MysqlDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\PausingSqliteTransactions;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\ImmediateWriterQueue;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriteScope;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Initialization\ConfigurationChecks;
use FreeDSx\Ldap\Server\Initialization\Requirement\ConnectionPerClientStorageRequirement;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Storage\FiberStorageRuntime;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;

final class FiberStorageRuntimeTest extends TestCase
{
    private FiberStorageRuntime $subject;

    protected function setUp(): void
    {
        $this->subject = new FiberStorageRuntime(
            new EventLoopTaskSpawner(EventLoop::create()),
            new RecordingSleeper(),
        );
    }

    public function test_a_sqlite_transaction_waits_for_its_lock_without_blocking_the_other_clients(): void
    {
        self::assertInstanceOf(
            PausingSqliteTransactions::class,
            $this->subject->transactions(
                PdoConfig::forSqlite('/var/lib/ldap.sqlite'),
                new SqliteDialect(),
            ),
        );
    }

    public function test_a_mysql_transaction_waits_in_the_database(): void
    {
        $dialect = new MysqlDialect();

        self::assertSame(
            $dialect,
            $this->subject->transactions(
                PdoConfig::forMysql(
                    'mysql:host=localhost;dbname=ldap',
                    'user',
                    'secret',
                ),
                $dialect,
            ),
        );
    }

    public function test_it_requires_storage_each_client_can_open(): void
    {
        $options = TestServerOptions::defaults();

        self::assertEquals(
            new ConfigurationChecks([new ConnectionPerClientStorageRequirement($options)]),
            $this->subject->checks($options),
        );
    }

    public function test_it_writes_in_place_even_when_told_to_serialize_swoole_writes(): void
    {
        self::assertInstanceOf(
            ImmediateWriterQueue::class,
            $this->subject->writerQueue(
                PdoConfig::forSqlite('/var/lib/ldap.sqlite')->setSerializeSwooleWrites(true),
                new WriteScope(),
                static function (): void {},
            ),
        );
    }
}
