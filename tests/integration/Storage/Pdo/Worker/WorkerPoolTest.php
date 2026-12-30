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

namespace Tests\Integration\FreeDSx\Ldap\Storage\Pdo\Worker;

use Closure;
use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\ConnectionSettings;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Operation;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\QueryException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\Worker;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\WorkerPool;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\WorkerStarter;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\System\Process\Script\ScriptStarter;
use FreeDSx\Socket\Io\EventLoopIo;
use FreeDSx\Socket\Io\Waiter\EventLoopWaiter;
use FreeDSx\Socket\Socket;
use FreeDSx\Socket\SocketOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;
use Tests\Support\FreeDSx\Ldap\Pdo\QueryWorkerProcesses;
use Tests\Support\FreeDSx\Ldap\RequiresOperatingSystemTrait;

use function count;
use function feof;
use function file_get_contents;
use function file_put_contents;
use function fread;
use function getenv;
use function mkdir;
use function putenv;
use function rmdir;
use function scandir;
use function stream_set_timeout;
use function stream_socket_pair;
use function sys_get_temp_dir;
use function touch;
use function uniqid;
use function unlink;

use const PATH_SEPARATOR;
use const PHP_OS_FAMILY;
use const STREAM_IPPROTO_IP;
use const STREAM_PF_INET;
use const STREAM_PF_UNIX;
use const STREAM_SOCK_STREAM;

final class WorkerPoolTest extends TestCase
{
    use RequiresOperatingSystemTrait;

    private EventLoop $loop;

    private FrozenClock $clock;

    private WorkerPool $subject;

    protected function setUp(): void
    {
        $this->loop = EventLoop::create();
        $this->clock = FrozenClock::fromString('2026-01-01 00:00:00');
        $this->subject = $this->pool(maxWorkers: 2);
    }

    protected function tearDown(): void
    {
        $this->subject->stop();
    }

    public function test_a_released_worker_is_lent_again(): void
    {
        $this->loop->run(function (): void {
            $worker = $this->subject->take();
            $this->subject->release($worker);

            self::assertSame(
                $worker,
                $this->subject->take(),
            );
        });
    }

    public function test_another_worker_starts_while_the_first_one_stays_in_use(): void
    {
        $this->loop->run(function (): void {
            $first = $this->subject->take();
            $second = $this->subject->take();

            self::assertNotSame(
                $first,
                $second,
            );
            self::assertTrue($this->isWorking($second));
        });
    }

    public function test_those_who_wait_for_a_worker_get_it_in_order(): void
    {
        $this->subject = $this->pool(maxWorkers: 1);
        $log = new CallLog();

        $this->loop->run(function () use ($log): void {
            $worker = $this->subject->take();
            foreach (['first', 'second'] as $name) {
                $this->loop->spawn(function () use ($worker, $log, $name): void {
                    $lent = $this->subject->take();
                    self::assertSame(
                        $worker,
                        $lent,
                    );
                    $log->record($name);
                    $this->subject->release($lent);
                });
            }
            $this->loop->sleep(0.0);
            $log->record('released');
            $this->subject->release($worker);
        });

        self::assertSame(
            ['released', 'first', 'second'],
            $log->entries,
        );
    }

    public function test_a_worker_lost_while_others_wait_is_replaced_for_them(): void
    {
        $this->subject = $this->pool(maxWorkers: 1);
        $isWorking = false;

        $this->loop->run(function () use (&$isWorking): void {
            $lost = $this->subject->take();
            $this->loop->spawn(function () use (&$isWorking): void {
                $isWorking = $this->isWorking($this->subject->take());
            });
            $this->loop->sleep(0.0);
            $lost->kill();
            $this->subject->release($lost);
        });

        self::assertTrue($isWorking);
    }

    public function test_a_worker_unused_for_a_minute_is_ended(): void
    {
        $this->loop->run(function (): void {
            $unused = $this->subject->take();
            $this->subject->release($unused);
            $this->clock->setTo($this->clock->now()->modify('+60 seconds'));

            self::assertNotSame(
                $unused,
                $this->subject->take(),
            );
            self::assertFalse($unused->isUsable());
        });
    }

    public function test_a_worker_unused_for_a_while_opens_its_database_again(): void
    {
        $this->loop->run(function (): void {
            $worker = $this->subject->take();
            $worker->ask(
                Operation::Command,
                ['CREATE TEMPORARY TABLE kept (id INTEGER)'],
            );
            $this->subject->release($worker);
            $this->clock->setTo($this->clock->now()->modify('+10 seconds'));

            self::assertSame(
                $worker,
                $this->subject->take(),
            );
            self::assertSame(
                0,
                $this->totalFrom(
                    $worker,
                    "SELECT COUNT(*) AS total FROM sqlite_temp_master WHERE name = 'kept'",
                ),
            );
        });
    }

    public function test_a_worker_that_was_killed_while_unused_is_not_lent_again(): void
    {
        $this->loop->run(function (): void {
            $killed = $this->subject->take();
            self::assertTrue($this->isWorking($killed));
            $this->subject->release($killed);
            self::assertCount(
                1,
                QueryWorkerProcesses::ids(),
            );
            QueryWorkerProcesses::kill();
            while (!$killed->hasEnded()) {
                $this->loop->sleep(0.001);
            }
            $next = $this->subject->take();

            self::assertNotSame(
                $killed,
                $next,
            );
            self::assertTrue($this->isWorking($next));
        });
    }

    public function test_a_worker_outlives_the_signals_that_stop_the_server(): void
    {
        $this->requireUnix('Windows has no such signals.');

        $this->loop->run(function (): void {
            $worker = $this->subject->take();
            self::assertTrue($this->isWorking($worker));
            self::assertCount(
                1,
                QueryWorkerProcesses::ids(),
            );
            QueryWorkerProcesses::signal(2);
            QueryWorkerProcesses::signal(15);

            self::assertTrue($this->isWorking($worker));
        });
    }

    public function test_a_worker_waits_for_a_statement_longer_than_php_lets_other_sockets_wait(): void
    {
        $this->runConfigured(
            'default_socket_timeout = 0',
            function (): void {
                $worker = $this->subject->take();

                self::assertTrue($this->isWorking($worker));

                $this->loop->sleep(0.05);

                self::assertTrue($this->isWorking($worker));
            },
        );
    }

    public function test_a_worker_that_runs_out_of_memory_logs_the_reason_and_is_replaced(): void
    {
        $this->subject = $this->pool(
            maxWorkers: 1,
            memoryLimit: 16_777_216,
        );
        $failure = null;

        $log = $this->runConfigured(
            'log_errors = 0',
            function () use (&$failure): void {
                $worker = $this->subject->take();

                try {
                    $this->totalFrom(
                        $worker,
                        'SELECT hex(zeroblob(10000000)) AS total',
                    );
                } catch (QueryException $e) {
                    $failure = $e;
                }
                $this->subject->release($worker);

                self::assertTrue($this->isWorking($this->subject->take()));
            },
        );

        self::assertNotNull($failure);
        self::assertStringContainsString(
            'Allowed memory size of 16777216 bytes exhausted',
            $log,
        );
    }

    public function test_a_worker_passes_on_why_it_cannot_reach_the_database(): void
    {
        $this->subject = $this->pool(
            maxWorkers: 1,
            database: sys_get_temp_dir() . '/' . uniqid('missing-') . '/database.sqlite',
        );
        $this->expectException(QueryException::class);
        $this->expectExceptionMessage('unable to open database file');

        $this->loop->run(fn() => $this->isWorking($this->subject->take()));
    }

    public function test_a_worker_told_to_end_gives_its_descriptor_back_at_once(): void
    {
        $this->requireUnix('Windows does not list the open descriptors.');

        $this->loop->run(function (): void {
            $worker = $this->subject->take();
            self::assertTrue($this->isWorking($worker));
            $open = $this->countDescriptors();
            $worker->end();

            self::assertSame(
                $open - 1,
                $this->countDescriptors(),
            );
        });
    }

    public function test_a_worker_can_be_released_after_the_pool_stopped(): void
    {
        $this->loop->run(function (): void {
            $worker = $this->subject->take();
            $this->subject->stop();
            $this->subject->release($worker);

            self::assertTrue($worker->hasEnded());
        });
    }

    public function test_no_process_is_left_once_the_pool_stopped(): void
    {
        $running = [];

        $this->loop->run(function () use (&$running): void {
            $this->subject->take();
            $this->subject->release($this->subject->take());
            $running = QueryWorkerProcesses::ids();
        });
        $this->subject->stop();

        self::assertCount(
            2,
            $running,
        );
        self::assertSame(
            [],
            QueryWorkerProcesses::ids(),
        );
    }

    public function test_a_client_sees_its_connection_end_when_a_worker_started_after_it_connected(): void
    {
        $pair = stream_socket_pair(
            PHP_OS_FAMILY === 'Windows' ? STREAM_PF_INET : STREAM_PF_UNIX,
            STREAM_SOCK_STREAM,
            STREAM_IPPROTO_IP,
        );
        self::assertIsArray($pair);
        [$client, $accepted] = $pair;
        stream_set_timeout(
            $client,
            5,
        );
        $server = new Socket(
            $accepted,
            (new SocketOptions())->setStreamWaiter(new EventLoopWaiter($this->loop)),
        );

        $this->loop->run(function () use ($server): void {
            self::assertTrue($this->isWorking($this->subject->take()));
            $server->close();
        });

        self::assertSame(
            '',
            fread(
                $client,
                1,
            ),
        );
        self::assertTrue(feof($client));
    }

    /**
     * @param Closure(): void $task Run with the settings in the configuration of each worker it starts.
     * @return string What the workers logged.
     */
    private function runConfigured(
        string $settings,
        Closure $task,
    ): string {
        $configuration = sys_get_temp_dir() . '/' . uniqid('query-worker-');
        $log = $configuration . '/errors.log';
        mkdir($configuration);
        touch($log);
        file_put_contents(
            $configuration . '/worker.ini',
            $settings . "\nerror_log = '" . $log . "'",
        );
        $directories = getenv('PHP_INI_SCAN_DIR');
        putenv('PHP_INI_SCAN_DIR=' . $directories . PATH_SEPARATOR . $configuration);

        try {
            $this->loop->run($task);

            return (string) file_get_contents($log);
        } finally {
            putenv($directories === false
                ? 'PHP_INI_SCAN_DIR'
                : 'PHP_INI_SCAN_DIR=' . $directories);
            unlink($configuration . '/worker.ini');
            unlink($log);
            rmdir($configuration);
        }
    }

    private function pool(
        int $maxWorkers,
        string $database = ':memory:',
        ?int $memoryLimit = null,
    ): WorkerPool {
        return new WorkerPool(
            new WorkerStarter(
                ConnectionSettings::of(PdoConfig::forSqlite($database)),
                new ScriptStarter(new EventLoopIo(new EventLoopWaiter($this->loop))),
                $memoryLimit,
            ),
            $this->loop,
            $this->clock,
            $maxWorkers,
        );
    }

    private function countDescriptors(): int
    {
        return count((array) scandir('/dev/fd'));
    }

    private function isWorking(Worker $worker): bool
    {
        return $this->totalFrom(
            $worker,
            'SELECT 1 AS total',
        ) === 1;
    }

    private function totalFrom(
        Worker $worker,
        string $query,
    ): mixed {
        $row = $worker
            ->ask(
                Operation::Query,
                [$query, []],
            )
            ->nextRow();

        return $row === false
            ? null
            : $row['total'];
    }
}
