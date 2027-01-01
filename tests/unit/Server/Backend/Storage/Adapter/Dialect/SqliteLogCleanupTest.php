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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteLogCleanup;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoSessionStatements;
use PDO;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;

use function clearstatcache;
use function filesize;

final class SqliteLogCleanupTest extends TestCase
{
    private const MAX_LOG_SIZE = 100_000;

    private const BUSY_TIMEOUT = 1_234;

    private ThrowawaySqliteDatabase $database;

    private ?PDO $pdo;

    private ?PDO $otherProcess;

    private FrozenClock $clock;

    protected function setUp(): void
    {
        $this->database = ThrowawaySqliteDatabase::create();
        $this->pdo = $this->connect();
        $this->otherProcess = $this->connect();
        $this->clock = FrozenClock::fromString('2026-01-01 00:00:00');
        $this->pdo->exec('CREATE TABLE entries (content BLOB)');
    }

    protected function tearDown(): void
    {
        // Windows cannot delete a database that a connection still holds open.
        $this->pdo = null;
        $this->otherProcess = null;
        $this->database->drop();
    }

    public function test_a_log_over_the_limit_starts_over_with_the_next_write(): void
    {
        $subject = $this->subject(new SqliteDialect());

        $this->write(
            $subject,
            self::MAX_LOG_SIZE,
        );
        $this->write($subject);

        self::assertLessThan(
            self::MAX_LOG_SIZE,
            $this->logSize(),
        );
        self::assertSame(
            2,
            $this->countWrites(),
        );
    }

    public function test_a_log_within_the_limit_is_left_alone(): void
    {
        $subject = $this->subject(new SqliteDialect());
        $this->write($subject);
        $size = $this->logSize();

        $this->write($subject);

        self::assertGreaterThan(
            $size,
            $this->logSize(),
        );
    }

    public function test_a_write_by_another_process_puts_the_cleanup_off(): void
    {
        $subject = $this->subject($this->followedByAnotherWriter());

        $this->write(
            $subject,
            self::MAX_LOG_SIZE,
        );
        $this->otherProcess?->exec("COMMIT; INSERT INTO entries VALUES ('other')");

        self::assertGreaterThan(
            self::MAX_LOG_SIZE,
            $this->logSize(),
        );
        self::assertSame(
            self::BUSY_TIMEOUT,
            $this->numberFrom('PRAGMA busy_timeout'),
        );

        $this->clock->setTo($this->clock->now()->modify('+1 second'));
        $this->write($subject);
        $this->write($subject);

        self::assertLessThan(
            self::MAX_LOG_SIZE,
            $this->logSize(),
        );
        self::assertSame(
            4,
            $this->countWrites(),
        );
    }

    private function followedByAnotherWriter(): PdoTransactionDialectInterface
    {
        $dialect = new SqliteDialect();
        $commits = 0;
        $transactions = self::createStub(PdoTransactionDialectInterface::class);
        $transactions
            ->method('beginTransaction')
            ->willReturnCallback($dialect->beginTransaction(...));
        $transactions
            ->method('commit')
            ->willReturnCallback(function (PDO $pdo) use ($dialect, &$commits): void {
                $dialect->commit($pdo);
                if (++$commits === 1) {
                    $this->otherProcess?->exec('BEGIN IMMEDIATE');
                }
            });

        return $transactions;
    }

    private function subject(PdoTransactionDialectInterface $transactions): SqliteLogCleanup
    {
        return new SqliteLogCleanup(
            $transactions,
            $this->clock,
            self::BUSY_TIMEOUT,
            self::MAX_LOG_SIZE,
        );
    }

    private function write(
        SqliteLogCleanup $subject,
        int $size = 1,
    ): void {
        $pdo = $this->pdo ?? $this->connect();

        $subject->beginTransaction($pdo);
        $pdo->exec("INSERT INTO entries VALUES (zeroblob({$size}))");
        $subject->commit($pdo);
    }

    private function countWrites(): int
    {
        return $this->numberFrom('SELECT COUNT(*) FROM entries');
    }

    private function numberFrom(string $query): int
    {
        $result = ($this->pdo ?? $this->connect())->query($query);
        self::assertNotFalse($result);

        return (int) $result->fetchColumn();
    }

    private function logSize(): int
    {
        clearstatcache();

        return (int) filesize($this->database->path . '-wal');
    }

    private function connect(): PDO
    {
        $pdo = $this->database->connect();
        $settings = new PdoSessionStatements(
            $this->database->config()
                ->setSqliteBusyTimeout(self::BUSY_TIMEOUT),
        );
        foreach ($settings->all() as $statement) {
            $pdo->exec($statement);
        }

        return $pdo;
    }
}
