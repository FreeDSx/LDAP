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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\WorkerLimits;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\WorkerPdoFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\EventLoopWriterQueue;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\ImmediateWriterQueue;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriterQueueInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriteScope;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Initialization\ConfigurationChecks;
use FreeDSx\Ldap\Server\Initialization\Requirement\QueryWorkerRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\SeveralConnectionsStorageRequirement;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Storage\FiberStorageRuntime;
use FreeDSx\Ldap\Server\System\Clock\SystemClock;
use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use FreeDSx\Ldap\Server\System\Process\Script\ScriptStarter;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use FreeDSx\Socket\Io\EventLoopIo;
use FreeDSx\Socket\Io\Waiter\EventLoopWaiter;
use PDO;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class FiberStorageRuntimeTest extends TestCase
{
    private PhpRuntime $php;

    private FiberStorageRuntime $subject;

    protected function setUp(): void
    {
        $this->php = new PhpRuntime();
        $this->subject = $this->runtime(new WorkerLimits());
    }

    public function test_it_requires_storage_that_several_connections_can_open(): void
    {
        $options = TestServerOptions::defaults();

        self::assertEquals(
            new ConfigurationChecks([new SeveralConnectionsStorageRequirement($options)]),
            $this->subject->checks($options),
        );
    }

    public function test_it_must_be_able_to_start_query_workers_when_they_are_needed(): void
    {
        $options = TestServerOptions::defaults();
        $subject = $this->runtime(new WorkerLimits(
            8,
            4,
        ));

        self::assertEquals(
            new ConfigurationChecks([
                new SeveralConnectionsStorageRequirement($options),
                new QueryWorkerRequirement($this->php),
            ]),
            $subject->checks($options),
        );
    }

    /**
     * @return array<string, array{PdoConfig, class-string<WriterQueueInterface>}>
     */
    public static function writerQueuesProvider(): array
    {
        return [
            'SQLite, whatever Swoole is told to do' => [
                PdoConfig::forSqlite('/var/lib/ldap.sqlite')->setSerializeSwooleWrites(false),
                EventLoopWriterQueue::class,
            ],
            'MySQL, whatever Swoole is told to do' => [
                self::mysql()->setSerializeSwooleWrites(true),
                ImmediateWriterQueue::class,
            ],
        ];
    }

    /**
     * @param class-string<WriterQueueInterface> $expected
     */
    #[DataProvider('writerQueuesProvider')]
    public function test_writes_are_queued_only_where_the_database_makes_one_at_a_time(
        PdoConfig $config,
        string $expected,
    ): void {
        self::assertInstanceOf(
            $expected,
            $this->subject->writerQueue(
                $config,
                new WriteScope(),
                static function (): void {},
            ),
        );
    }

    #[TestWith([true])]
    #[TestWith([false])]
    public function test_long_reads_are_apart_only_when_the_workers_do_not_take_every_read(bool $takeEveryRead): void
    {
        $connections = $this->runtime(new WorkerLimits(
            8,
            1,
            $takeEveryRead,
        ))->connections(
            PdoConfig::forSqlite('/var/lib/ldap.sqlite'),
            new PDO('sqlite::memory:'),
            static fn(): PDO => new PDO('sqlite::memory:'),
        );

        self::assertSame(
            $takeEveryRead,
            $connections->longReads === null,
        );
    }

    private function runtime(WorkerLimits $limits): FiberStorageRuntime
    {
        $loop = EventLoop::create();
        $tasks = new EventLoopTaskSpawner($loop);
        $clock = new SystemClock();

        return new FiberStorageRuntime(
            $limits,
            $tasks,
            $clock,
            new WorkerPdoFactory(
                $loop,
                $tasks,
                $clock,
                RunnerConfig::forFiber(),
                new ScriptStarter(new EventLoopIo(new EventLoopWaiter($loop))),
            ),
            $this->php,
        );
    }

    private static function mysql(): PdoConfig
    {
        return PdoConfig::forMysql(
            'mysql:host=localhost;dbname=ldap',
            'ldap',
            'secret',
        );
    }
}
