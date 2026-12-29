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

use FreeDSx\EventLoop\Channel;
use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;
use Tests\Support\FreeDSx\Ldap\Pdo\QueryWorkerProcesses;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawayMysqlDatabase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function array_column;
use function iterator_to_array;

/**
 * Tasks that share one process and MySQL, in a database of its own per test and gated on MYSQL_DSN.
 */
final class MysqlQueryWorkersTest extends TestCase
{
    private ?ThrowawayMysqlDatabase $database = null;

    private EventLoop $loop;

    private EventLoopTaskSpawner $tasks;

    private PdoConnection $connection;

    protected function setUp(): void
    {
        $this->database = ThrowawayMysqlDatabase::create();

        if ($this->database === null) {
            self::markTestSkipped('MySQL is not available (set MYSQL_DSN and ensure the server is reachable).');
        }
        $container = Container::forServer(
            TestServerOptions::forStorage($this->database->config())
                ->setRunnerConfig(RunnerConfig::forFiber()),
        );
        $this->loop = $container->get(EventLoop::class);
        $this->tasks = $container->get(EventLoopTaskSpawner::class);
        $this->connection = $container->get(PdoConnection::class);
        $this->connection->execute('CREATE TABLE things (id INT PRIMARY KEY, total INT NOT NULL)');
        $this->connection->execute('INSERT INTO things VALUES (1, 0), (2, 0)');
    }

    protected function tearDown(): void
    {
        $this->database?->drop();
    }

    public function test_another_task_reads_while_a_write_waits_for_a_lock_inside_the_database(): void
    {
        $log = new CallLog();

        $this->tasks->runLoop(function () use ($log): void {
            $holder = $this->database?->recordingConnection();
            $holder?->beginTransaction();
            $holder?->exec('UPDATE things SET total = 1 WHERE id = 1');
            $this->tasks->spawn(function () use ($log): void {
                $this->connection->atomic(fn() => $this->add(1));
                $log->record('written');
            });
            $this->loop->sleep(0.0);

            self::assertSame(
                [0, 0],
                $this->totals(),
            );

            $log->record('read');
            $holder?->commit();
        });

        self::assertSame(
            ['read', 'written'],
            $log->entries,
        );
        self::assertSame(
            [2, 0],
            $this->totals(),
        );
    }

    public function test_a_transaction_the_database_ends_for_a_deadlock_runs_again(): void
    {
        $attempts = 0;

        $this->tasks->runLoop(function () use (&$attempts): void {
            /** @var array<int, Channel<true>> $isLocked */
            $isLocked = [
                1 => new Channel($this->loop),
                2 => new Channel($this->loop),
            ];
            foreach ([[1, 2], [2, 1]] as [$first, $second]) {
                $this->tasks->spawn(function () use ($first, $second, $isLocked, &$attempts): void {
                    $isFirstAttempt = true;
                    $this->connection->atomic(
                        function () use ($first, $second, $isLocked, &$attempts, &$isFirstAttempt): void {
                            $attempts++;
                            $this->add($first);
                            if ($isFirstAttempt) {
                                $isFirstAttempt = false;
                                $isLocked[$first]->push(true);
                                $isLocked[$second]->pop(10.0);
                            }
                            $this->add($second);
                        },
                    );
                });
            }
        });

        self::assertSame(
            3,
            $attempts,
        );
        self::assertSame(
            [2, 2],
            $this->totals(),
        );
    }

    public function test_a_killed_worker_fails_only_the_request_it_ran(): void
    {
        $this->tasks->runLoop(function (): void {
            $failure = null;

            try {
                $this->connection->atomic(function (): void {
                    $this->add(1);
                    QueryWorkerProcesses::kill();
                    $this->add(2);
                });
            } catch (StorageIoException $e) {
                $failure = $e;
            }

            self::assertNotNull($failure);

            $this->connection->atomic(fn() => $this->add(2));
        });

        self::assertSame(
            [0, 1],
            $this->totals(),
        );
    }

    public function test_nothing_is_stored_after_a_transaction_lost_its_connection(): void
    {
        $this->tasks->runLoop(function (): void {
            $failure = null;

            try {
                $this->connection->atomic(function (): void {
                    $this->add(1);
                    $this->database
                        ?->recordingConnection()
                        ->exec('KILL ' . $this->connectionId());

                    try {
                        $this->add(1);
                    } catch (StorageIoException) {
                        $this->add(2);
                    }
                });
            } catch (StorageIoException $e) {
                $failure = $e;
            }

            self::assertNotNull($failure);
        });

        self::assertSame(
            [0, 0],
            $this->totals(),
        );
    }

    private function connectionId(): ?int
    {
        return $this->connection
            ->execute('SELECT CONNECTION_ID() AS id')
            ->fetchIntColumn();
    }

    private function add(int $id): void
    {
        $this->connection->execute(
            'UPDATE things SET total = total + 1 WHERE id = ?',
            [$id],
        );
    }

    /**
     * @return list<mixed>
     */
    private function totals(): array
    {
        $rows = $this->connection
            ->execute('SELECT total FROM things ORDER BY id')
            ->rows();

        return array_column(
            iterator_to_array(
                $rows,
                false,
            ),
            'total',
        );
    }
}
