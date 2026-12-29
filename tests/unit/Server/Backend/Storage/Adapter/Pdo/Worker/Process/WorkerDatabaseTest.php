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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Process;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\ConnectionSettings;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Process\WorkerDatabase;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use PDOStatement;
use PHPUnit\Framework\TestCase;

use function str_pad;

final class WorkerDatabaseTest extends TestCase
{
    private WorkerDatabase $subject;

    protected function setUp(): void
    {
        $this->subject = new WorkerDatabase();
        $this->subject->configure(ConnectionSettings::of(PdoConfig::forSqlite(':memory:')));
    }

    public function test_it_knows_of_a_transaction_that_a_command_began(): void
    {
        $inTransaction = [$this->subject->isInTransaction()];

        foreach (['BEGIN IMMEDIATE', 'ROLLBACK'] as $command) {
            $this->subject->connection()->exec($command);
            $inTransaction[] = $this->subject->isInTransaction();
        }

        self::assertSame(
            [false, true, false],
            $inTransaction,
        );
    }

    public function test_a_kept_statement_is_used_for_the_next_run_of_its_query(): void
    {
        $statement = $this->prepareAndKeep('SELECT 1');

        self::assertSame(
            $statement,
            $this->subject->prepare('SELECT 1'),
        );
    }

    public function test_a_statement_with_large_values_is_not_kept(): void
    {
        $statement = $this->prepareAndKeep(
            'SELECT 1',
            131_072,
        );

        self::assertNotSame(
            $statement,
            $this->subject->prepare('SELECT 1'),
        );
    }

    public function test_a_long_query_is_not_kept_and_leaves_the_others(): void
    {
        $long = self::queryOf(131_073);
        $kept = $this->prepareAndKeep('SELECT 1');
        $statement = $this->prepareAndKeep($long);

        self::assertNotSame(
            $statement,
            $this->subject->prepare($long),
        );
        self::assertSame(
            $kept,
            $this->subject->prepare('SELECT 1'),
        );
    }

    public function test_the_statement_unused_the_longest_makes_room_for_another(): void
    {
        $first = $this->prepareAndKeep(
            'SELECT 1',
            60_000,
        );
        $second = $this->prepareAndKeep(
            'SELECT 2',
            60_000,
        );
        $this->subject->keep(
            'SELECT 1',
            $this->subject->prepare('SELECT 1'),
            60_000,
        );
        $this->prepareAndKeep(
            'SELECT 3',
            60_000,
        );

        self::assertNotSame(
            $second,
            $this->subject->prepare('SELECT 2'),
        );
        self::assertSame(
            $first,
            $this->subject->prepare('SELECT 1'),
        );
    }

    private function prepareAndKeep(
        string $query,
        int $valueSize = 0,
    ): PDOStatement {
        $statement = $this->subject->prepare($query);
        $this->subject->keep(
            $query,
            $statement,
            $valueSize,
        );

        return $statement;
    }

    private static function queryOf(int $size): string
    {
        return str_pad(
            'SELECT 1',
            $size,
        );
    }
}
