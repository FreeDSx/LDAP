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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Pause;

use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoTxState;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Pause\SqliteStatementPause;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\EventLoopSleeper;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use PDO;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;

use function defined;
use function implode;
use function range;

use const PHP_VERSION_ID;

final class SqliteStatementPauseTest extends TestCase
{
    private const PAUSED_AT_ONCE = 16;

    /**
     * One more than may pause at once to show that each pause is given back.
     */
    private const ROWS = self::PAUSED_AT_ONCE + 1;

    private const TEN_SECONDS = 10_000_000_000;

    private RecordingSleeper $sleeper;

    private SqliteStatementPause $subject;

    private PdoTxState $transaction;

    private PDO $pdo;

    protected function setUp(): void
    {
        if (defined('SWOOLE_HOOK_PDO_SQLITE')) {
            self::markTestSkipped('The SQLite driver of this Swoole build cannot call back into PHP.');
        }

        $this->sleeper = new RecordingSleeper();
        $this->subject = $this->pausingAfter(0);
        $this->transaction = new PdoTxState();
        $this->pdo = self::connection();
    }

    public function test_a_statement_pauses_on_each_row_once_its_slice_is_over(): void
    {
        self::assertSame(
            range(
                1,
                self::ROWS,
            ),
            $this->sortedIds(),
        );
        self::assertSame(
            self::ROWS,
            $this->sleeper->yields,
        );
    }

    public function test_a_statement_that_ends_within_its_slice_does_not_pause(): void
    {
        $this->subject = $this->pausingAfter(self::TEN_SECONDS);

        self::assertCount(
            self::ROWS,
            $this->sortedIds(),
        );
        self::assertSame(
            0,
            $this->sleeper->yields,
        );
    }

    public function test_a_statement_inside_a_transaction_does_not_pause(): void
    {
        $this->transaction->depth = 1;

        self::assertCount(
            self::ROWS,
            $this->sortedIds(),
        );
        self::assertSame(
            0,
            $this->sleeper->yields,
        );
    }

    public function test_a_statement_past_the_most_that_pause_at_once_runs_through(): void
    {
        $loop = EventLoop::create();
        $tasks = new EventLoopTaskSpawner($loop);
        $log = new CallLog();
        $this->subject = new SqliteStatementPause(
            new EventLoopSleeper(
                $loop,
                $tasks,
            ),
            0,
        );

        $tasks->runLoop(function () use ($tasks, $log): void {
            for ($i = 1; $i <= self::PAUSED_AT_ONCE + 1; $i++) {
                $tasks->spawn(function () use ($i, $log): void {
                    $this->sortedIds(self::connection());
                    $log->record("statement $i");
                });
            }
        });

        self::assertCount(
            self::PAUSED_AT_ONCE + 1,
            $log->entries,
        );
        self::assertSame(
            'statement ' . (self::PAUSED_AT_ONCE + 1),
            $log->entries[0],
        );
    }

    public function test_the_pause_is_a_condition_of_its_own_where_there_is_no_other(): void
    {
        self::assertSame(
            'freedsx_pause()',
            $this->subject->before(''),
        );
        self::assertSame(
            'freedsx_pause() AND id > 1',
            $this->subject->before('id > 1'),
        );
    }

    private function pausingAfter(int $slice): SqliteStatementPause
    {
        return new SqliteStatementPause(
            $this->sleeper,
            $slice,
        );
    }

    /**
     * @return list<int>
     */
    private function sortedIds(?PDO $pdo = null): array
    {
        $pdo ??= $this->pdo;
        $this->subject->starting(
            $pdo,
            $this->transaction,
        );
        $statement = $pdo->query('SELECT id FROM t WHERE ' . $this->subject->before('id > 0') . ' ORDER BY -id DESC');
        self::assertNotFalse($statement);
        /** @var list<int> $ids */
        $ids = $statement->fetchAll(PDO::FETCH_COLUMN);

        return $ids;
    }

    private static function connection(): PDO
    {
        $pdo = PHP_VERSION_ID < 80400
            ? new PDO('sqlite::memory:')
            : PDO::connect('sqlite::memory:');
        $pdo->exec('CREATE TABLE t (id INTEGER PRIMARY KEY)');
        $pdo->exec('INSERT INTO t (id) VALUES (' . implode(
            '), (',
            range(
                1,
                self::ROWS,
            ),
        ) . ')');

        return $pdo;
    }
}
