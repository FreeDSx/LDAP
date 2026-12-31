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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\PausingSqliteTransactions;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use PDO;
use PDOException;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\CallbackSleeper;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\ClockAdvancingSleeper;

use function array_sum;

final class PausingSqliteTransactionsTest extends TestCase
{
    private const BUSY_TIMEOUT = 100;

    private ThrowawaySqliteDatabase $database;

    private ?PDO $pdo;

    private ?PDO $otherProcess;

    private FrozenClock $clock;

    private ClockAdvancingSleeper $sleeper;

    protected function setUp(): void
    {
        $this->database = ThrowawaySqliteDatabase::create();
        $this->pdo = $this->database->connect();
        $this->otherProcess = $this->database->connect();
        $this->clock = FrozenClock::fromString('2026-01-01 00:00:00');
        $this->sleeper = new ClockAdvancingSleeper($this->clock);
    }

    protected function tearDown(): void
    {
        // Windows cannot delete a database that a connection still holds open.
        $this->pdo = null;
        $this->otherProcess = null;
        $this->database->drop();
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
        self::assertSame(
            self::BUSY_TIMEOUT,
            $this->busyTimeout(),
        );
    }

    public function test_it_gives_up_once_the_busy_timeout_has_passed(): void
    {
        $this->otherProcess?->exec('BEGIN IMMEDIATE');
        $failure = $this->failureToBegin();

        self::assertStringContainsString(
            'database is locked',
            (string) $failure?->getMessage(),
        );
        self::assertGreaterThanOrEqual(
            self::BUSY_TIMEOUT / 1_000,
            array_sum($this->sleeper->durations),
        );
        self::assertSame(
            self::BUSY_TIMEOUT,
            $this->busyTimeout(),
        );
    }

    public function test_a_pause_that_takes_longer_than_planned_counts_in_full(): void
    {
        $this->otherProcess?->exec('BEGIN IMMEDIATE');
        $pauses = 0;
        $sleeper = new CallbackSleeper(function () use (&$pauses): void {
            $pauses++;
            $this->clock->setTo($this->clock->now()->modify('+60 milliseconds'));
        });

        self::assertNotNull($this->failureToBegin($sleeper));
        self::assertSame(
            2,
            $pauses,
        );
    }

    public function test_it_does_not_repeat_a_failure_other_than_a_held_lock(): void
    {
        $this->subject($this->sleeper)->beginTransaction($this->pdo());

        self::assertNotNull($this->failureToBegin());
        self::assertSame(
            [],
            $this->sleeper->durations,
        );
    }

    private function failureToBegin(?SleeperInterface $sleeper = null): ?PDOException
    {
        try {
            $this->subject($sleeper ?? $this->sleeper)->beginTransaction($this->pdo());
        } catch (PDOException $e) {
            return $e;
        }

        return null;
    }

    private function subject(SleeperInterface $sleeper): PausingSqliteTransactions
    {
        return new PausingSqliteTransactions(
            new SqliteDialect(),
            new PdoErrorFactory(PdoDriver::Sqlite),
            $sleeper,
            $this->clock,
            self::BUSY_TIMEOUT,
        );
    }

    private function busyTimeout(): int
    {
        $timeout = $this->pdo()->query('PRAGMA busy_timeout');
        self::assertNotFalse($timeout);

        return (int) $timeout->fetchColumn();
    }

    private function pdo(): PDO
    {
        return $this->pdo ?? $this->database->connect();
    }
}
