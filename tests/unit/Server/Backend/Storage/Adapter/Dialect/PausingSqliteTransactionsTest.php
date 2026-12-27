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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoTransactionDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\PausingSqliteTransactions;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use PDO;
use PDOException;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\CallbackSleeper;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;

use function array_sum;

final class PausingSqliteTransactionsTest extends TestCase
{
    private const BUSY_TIMEOUT = 100;

    private ThrowawaySqliteDatabase $database;

    private ?PDO $pdo;

    private ?PDO $otherProcess;

    private RecordingSleeper $sleeper;

    protected function setUp(): void
    {
        $this->database = ThrowawaySqliteDatabase::create();
        $this->pdo = $this->database->connect();
        $this->otherProcess = $this->database->connect();
        $this->sleeper = new RecordingSleeper();
    }

    protected function tearDown(): void
    {
        // Windows cannot delete a database that a connection still holds open.
        $this->pdo = null;
        $this->otherProcess = null;
        $this->database->drop();
    }

    public function test_it_begins_without_a_pause_when_the_lock_is_free(): void
    {
        $subject = $this->subject($this->sleeper);

        $subject->beginTransaction($this->pdo());

        self::assertFalse($subject->isOutsideTransaction($this->pdo()));
        self::assertSame(
            [],
            $this->sleeper->durations,
        );
    }

    public function test_it_begins_once_another_process_releases_the_lock(): void
    {
        $this->otherProcess?->exec('BEGIN IMMEDIATE');
        $pauses = 0;
        $subject = $this->subject(new CallbackSleeper(function () use (&$pauses): void {
            if (++$pauses === 3) {
                $this->otherProcess?->exec('COMMIT');
            }
        }));

        $subject->beginTransaction($this->pdo());

        self::assertSame(
            3,
            $pauses,
        );
        self::assertFalse($subject->isOutsideTransaction($this->pdo()));
    }

    public function test_it_gives_up_once_it_has_waited_for_the_busy_timeout(): void
    {
        $this->otherProcess?->exec('BEGIN IMMEDIATE');
        $failure = null;

        try {
            $this->subject($this->sleeper)->beginTransaction($this->pdo());
        } catch (PDOException $e) {
            $failure = $e;
        }

        self::assertNotNull($failure);
        self::assertStringContainsString(
            'database is locked',
            $failure->getMessage(),
        );
        self::assertGreaterThanOrEqual(
            self::BUSY_TIMEOUT / 1_000,
            array_sum($this->sleeper->durations),
        );
    }

    public function test_it_gives_up_at_once_without_a_busy_timeout(): void
    {
        $this->otherProcess?->exec('BEGIN IMMEDIATE');
        $failure = null;

        try {
            $this->subject(
                $this->sleeper,
                busyTimeout: 0,
            )->beginTransaction($this->pdo());
        } catch (PDOException $e) {
            $failure = $e;
        }

        self::assertNotNull($failure);
        self::assertSame(
            [],
            $this->sleeper->durations,
        );
    }

    public function test_it_does_not_repeat_a_failure_other_than_a_held_lock(): void
    {
        $subject = $this->subject($this->sleeper);
        $subject->beginTransaction($this->pdo());
        $failure = null;

        try {
            $subject->beginTransaction($this->pdo());
        } catch (PDOException $e) {
            $failure = $e;
        }

        self::assertNotNull($failure);
        self::assertSame(
            [],
            $this->sleeper->durations,
        );
    }

    public function test_only_the_begin_runs_without_a_busy_timeout(): void
    {
        $duringBegin = null;
        $transactions = $this->createMock(PdoTransactionDialectInterface::class);
        $transactions
            ->expects(self::once())
            ->method('beginTransaction')
            ->willReturnCallback(static function (PDO $pdo) use (&$duringBegin): void {
                $duringBegin = self::busyTimeoutOf($pdo);
            });

        $this->subject(
            $this->sleeper,
            $transactions,
        )->beginTransaction($this->pdo());

        self::assertSame(
            0,
            $duringBegin,
        );
        self::assertSame(
            self::BUSY_TIMEOUT,
            self::busyTimeoutOf($this->pdo()),
        );
    }

    public function test_the_busy_timeout_is_back_after_giving_up(): void
    {
        $this->otherProcess?->exec('BEGIN IMMEDIATE');

        try {
            $this->subject($this->sleeper)->beginTransaction($this->pdo());
        } catch (PDOException) {
        }

        self::assertSame(
            self::BUSY_TIMEOUT,
            self::busyTimeoutOf($this->pdo()),
        );
    }

    public function test_it_commits_and_rolls_back(): void
    {
        $subject = $this->subject($this->sleeper);

        $subject->beginTransaction($this->pdo());
        $this->pdo()->exec('CREATE TABLE kept (id INTEGER)');
        $subject->commit($this->pdo());
        $subject->beginTransaction($this->pdo());
        $this->pdo()->exec('CREATE TABLE dropped (id INTEGER)');
        $subject->rollBack($this->pdo());

        $tables = $this->pdo()->query('SELECT name FROM sqlite_master');
        self::assertNotFalse($tables);
        self::assertSame(
            ['kept'],
            $tables->fetchAll(PDO::FETCH_COLUMN),
        );
    }

    private function subject(
        SleeperInterface $sleeper,
        PdoTransactionDialectInterface $transactions = new SqliteDialect(),
        int $busyTimeout = self::BUSY_TIMEOUT,
    ): PausingSqliteTransactions {
        return new PausingSqliteTransactions(
            $transactions,
            new PdoErrorFactory(PdoDriver::Sqlite),
            $sleeper,
            $busyTimeout,
        );
    }

    private function pdo(): PDO
    {
        return $this->pdo ?? $this->database->connect();
    }

    private static function busyTimeoutOf(PDO $pdo): int
    {
        $timeout = $pdo->query('PRAGMA busy_timeout');
        self::assertNotFalse($timeout);

        return (int) $timeout->fetchColumn();
    }
}
