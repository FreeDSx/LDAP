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

use Closure;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\ImmediateWriterQueue;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriteScope;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Initialization\Advisory\BlockingSqliteAdvisory;
use FreeDSx\Ldap\Server\Initialization\ConfigurationChecks;
use FreeDSx\Ldap\Server\Initialization\Requirement\ConnectionPerClientStorageRequirement;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Storage\SwooleStorageRuntime;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Swoole\Coroutine;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class SwooleStorageRuntimeTest extends TestCase
{
    use RequiresExtensionsTrait;

    private SwooleStorageRuntime $subject;

    protected function setUp(): void
    {
        $this->subject = new SwooleStorageRuntime();
    }

    public function test_a_transaction_waits_in_the_database(): void
    {
        $dialect = new SqliteDialect();

        self::assertSame(
            $dialect,
            $this->subject->transactions(
                PdoConfig::forSqlite('/var/lib/ldap.sqlite'),
                $dialect,
            ),
        );
    }

    /**
     * @return array<string, array{PdoConfig, int}>
     */
    public static function batchedWritesProvider(): array
    {
        return [
            'sqlite' => [PdoConfig::forSqlite('/var/lib/ldap.sqlite'), 1],
            'mysql' => [
                PdoConfig::forMysql(
                    'mysql:host=localhost;dbname=ldap',
                    'ldap',
                    'secret',
                ),
                0,
            ],
        ];
    }

    public function test_it_requires_storage_each_coroutine_can_open_and_warns_when_sqlite_blocks(): void
    {
        $options = TestServerOptions::defaults();

        self::assertEquals(
            new ConfigurationChecks(
                [new ConnectionPerClientStorageRequirement($options)],
                [new BlockingSqliteAdvisory($options)],
            ),
            $this->subject->checks($options),
        );
    }

    public function test_it_writes_in_place_when_not_configured_to_serialize_writes(): void
    {
        self::assertInstanceOf(
            ImmediateWriterQueue::class,
            $this->subject->writerQueue(
                PdoConfig::forSqlite('/var/lib/ldap.sqlite')->setSerializeSwooleWrites(false),
                new WriteScope(),
                static function (): void {},
            ),
        );
    }

    #[DataProvider('batchedWritesProvider')]
    public function test_serialized_writes_are_batched_only_where_the_database_makes_one_write_at_a_time(
        PdoConfig $config,
        int $expectedBatches,
    ): void {
        $this->requireSwoole();
        $batches = 0;
        $queue = $this->subject->writerQueue(
            $config->setSerializeSwooleWrites(true),
            new WriteScope(),
            static function (Closure $batch) use (&$batches): void {
                $batches++;
                $batch();
            },
        );

        Coroutine\run(static function () use ($queue): void {
            for ($write = 0; $write < 3; $write++) {
                Coroutine::create(static function () use ($queue): void {
                    $queue->run(static function (): void {
                        Coroutine::sleep(0.001);
                    });
                });
            }
        });

        self::assertSame(
            $expectedBatches,
            $batches,
        );
    }
}
