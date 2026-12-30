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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\WorkerLimits;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\WorkerPdoFactory;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\System\Clock\SystemClock;
use FreeDSx\Ldap\Server\System\Process\Script\ScriptStarter;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use FreeDSx\Socket\Io\EventLoopIo;
use FreeDSx\Socket\Io\Waiter\EventLoopWaiter;
use PDO;
use PDOException;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;
use Tests\Support\FreeDSx\Ldap\Pdo\QueryWorkerProcesses;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;

use function array_column;
use function random_bytes;
use function range;

final class WorkerPdoTest extends TestCase
{
    private const COUNT_TO_1000 = 'WITH RECURSIVE counted(n) AS'
        . ' (SELECT 1 UNION ALL SELECT n + 1 FROM counted WHERE n < 1000) SELECT n, hex(zeroblob(500)) FROM counted';

    private ThrowawaySqliteDatabase $database;

    private EventLoopTaskSpawner $tasks;

    /**
     * @var Closure(): PDO
     */
    private Closure $open;

    protected function setUp(): void
    {
        $this->database = ThrowawaySqliteDatabase::create();
        $this->database
            ->connect()
            ->exec('CREATE TABLE things (id INTEGER PRIMARY KEY, content BLOB)');
        $loop = EventLoop::create();
        $this->tasks = new EventLoopTaskSpawner($loop);
        $this->open = (new WorkerPdoFactory(
            $loop,
            $this->tasks,
            new SystemClock(),
            RunnerConfig::forFiber(),
            new ScriptStarter(new EventLoopIo(new EventLoopWaiter($loop))),
        ))->opener(
            $this->database->config(),
            new WorkerLimits(
                2,
                2,
            ),
        );
    }

    protected function tearDown(): void
    {
        $this->database->drop();
    }

    public function test_it_reads_every_row_of_a_result_of_many_batches(): void
    {
        $this->tasks->runLoop(function (): void {
            $statement = ($this->open)()->query(self::COUNT_TO_1000);
            self::assertNotFalse($statement);
            $first = $statement->fetchColumn();
            $rest = array_column(
                $statement->fetchAll(),
                'n',
            );

            self::assertSame(
                range(
                    1,
                    1000,
                ),
                [$first, ...$rest],
            );
            self::assertFalse($statement->fetch());
        });
    }

    public function test_it_hands_over_large_values_unchanged_in_both_directions(): void
    {
        $this->tasks->runLoop(function (): void {
            $content = random_bytes(1_500_000);
            $pdo = ($this->open)();
            $insert = $pdo->prepare('INSERT INTO things VALUES (?, ?)');
            $insert->bindValue(
                1,
                7,
                PDO::PARAM_INT,
            );
            $insert->bindValue(
                2,
                $content,
                PDO::PARAM_LOB,
            );
            $insert->execute();
            $select = $pdo->prepare('SELECT * FROM things WHERE id = ?');
            $select->execute([7]);

            self::assertSame(
                1,
                $insert->rowCount(),
            );
            self::assertSame(
                [
                    'id' => 7,
                    'content' => $content,
                ],
                $select->fetch(),
            );
        });
    }

    public function test_another_task_runs_while_a_statement_does(): void
    {
        $log = new CallLog();

        $this->tasks->runLoop(function () use ($log): void {
            $this->tasks->spawn(static fn() => $log->record('other task'));
            ($this->open)()->exec('INSERT INTO things VALUES (1, NULL)');
            $log->record('statement');
        });

        self::assertSame(
            ['other task', 'statement'],
            $log->entries,
        );
    }

    public function test_only_the_connection_of_a_transaction_sees_it_before_the_commit(): void
    {
        $this->tasks->runLoop(function (): void {
            $writer = ($this->open)();
            $other = ($this->open)();
            $writer->beginTransaction();
            $writer->exec('INSERT INTO things VALUES (1, NULL)');
            $seen = [
                $this->countThings($writer),
                $this->countThings($other),
            ];
            $writer->commit();
            $seen[] = $this->countThings($other);

            self::assertSame(
                [1, 0, 1],
                $seen,
            );
            self::assertFalse($writer->inTransaction());
        });
    }

    public function test_commands_can_begin_and_end_a_transaction_too(): void
    {
        $this->tasks->runLoop(function (): void {
            $writer = ($this->open)();
            $other = ($this->open)();
            $writer->exec('BEGIN IMMEDIATE');
            $writer
                ->prepare('INSERT INTO things VALUES (1, NULL)')
                ->execute();
            $seen = [
                $writer->inTransaction(),
                $this->countThings($writer),
                $this->countThings($other),
            ];
            $writer->exec('COMMIT');

            self::assertSame(
                [true, 1, 0],
                $seen,
            );
            self::assertFalse($writer->inTransaction());
            self::assertSame(
                1,
                $this->countThings($other),
            );
        });
    }

    public function test_a_statement_that_fails_leaves_its_transaction_open(): void
    {
        $this->tasks->runLoop(function (): void {
            $pdo = ($this->open)();
            $pdo->beginTransaction();
            $pdo->exec('INSERT INTO things VALUES (1, NULL)');
            $error = $this->errorOf(static fn() => $pdo->exec('INSERT INTO things VALUES (1, NULL)'));

            self::assertSame(
                '23000',
                $error?->errorInfo[0] ?? null,
            );
            self::assertTrue($pdo->inTransaction());

            $pdo->rollBack();

            self::assertSame(
                0,
                $this->countThings($pdo),
            );
        });
    }

    public function test_a_transaction_that_is_abandoned_is_rolled_back(): void
    {
        $this->tasks->runLoop(function (): void {
            $abandoned = ($this->open)();
            $abandoned->beginTransaction();
            $abandoned->exec('INSERT INTO things VALUES (1, NULL)');
            unset($abandoned);
            $next = ($this->open)();
            $next->beginTransaction();
            $next->exec('INSERT INTO things VALUES (2, NULL)');
            $next->commit();

            self::assertSame(
                1,
                $this->countThings($next),
            );
        });
    }

    public function test_ending_a_transaction_that_is_not_open_fails(): void
    {
        $this->tasks->runLoop(function (): void {
            $pdo = ($this->open)();

            self::assertNotNull($this->errorOf($pdo->commit(...)));
            self::assertNotNull($this->errorOf($pdo->rollBack(...)));
        });
    }

    public function test_a_killed_worker_ends_its_connection_and_another_one_serves_the_next(): void
    {
        $this->tasks->runLoop(function (): void {
            $pdo = ($this->open)();
            $pdo->beginTransaction();
            QueryWorkerProcesses::kill();
            $errors = [
                $this->errorOf(static fn() => $pdo->exec('INSERT INTO things VALUES (1, NULL)')),
                $this->errorOf(static fn() => $pdo->exec('INSERT INTO things VALUES (1, NULL)')),
            ];

            self::assertSame(
                ['08006', '08006'],
                [
                    $errors[0]?->errorInfo[0] ?? null,
                    $errors[1]?->errorInfo[0] ?? null,
                ],
            );
            self::assertFalse($pdo->inTransaction());

            $next = ($this->open)();
            $next->beginTransaction();
            $next->exec('INSERT INTO things VALUES (1, NULL)');
            $next->commit();

            self::assertSame(
                1,
                $this->countThings($next),
            );
        });
    }

    public function test_the_workers_end_along_with_the_server(): void
    {
        $running = [];

        $this->tasks->runLoop(function () use (&$running): void {
            $pdo = ($this->open)();
            $this->countThings($pdo);
            $pdo->beginTransaction();
            $running = QueryWorkerProcesses::ids();
        });

        self::assertCount(
            2,
            $running,
        );
        self::assertSame(
            [],
            QueryWorkerProcesses::ids(),
        );
    }

    private function countThings(PDO $pdo): mixed
    {
        $statement = $pdo->query('SELECT COUNT(*) FROM things');

        return $statement === false
            ? null
            : $statement->fetchColumn();
    }

    /**
     * @param Closure(): mixed $operation
     */
    private function errorOf(Closure $operation): ?PDOException
    {
        try {
            $operation();
        } catch (PDOException $e) {
            return $e;
        }

        return null;
    }
}
