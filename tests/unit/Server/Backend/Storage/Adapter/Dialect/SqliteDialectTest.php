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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use PDO;
use PDOException;
use PHPUnit\Framework\TestCase;

final class SqliteDialectTest extends TestCase
{
    private PDO $pdo;

    private SqliteDialect $subject;

    protected function setUp(): void
    {
        $this->pdo = new PDO('sqlite::memory:');
        $this->subject = new SqliteDialect();
    }

    public function test_checking_a_connection_outside_a_transaction_confirms_it_and_opens_none(): void
    {
        self::assertTrue($this->subject->isOutsideTransaction($this->pdo));
        self::assertTrue($this->subject->isOutsideTransaction($this->pdo));
    }

    public function test_checking_a_connection_inside_a_transaction_leaves_that_transaction_open(): void
    {
        $this->pdo->exec('BEGIN IMMEDIATE');

        self::assertFalse($this->subject->isOutsideTransaction($this->pdo));
        $this->pdo->exec('COMMIT');
        self::assertTrue($this->subject->isOutsideTransaction($this->pdo));
    }

    public function test_applying_a_schema_commits_every_statement_and_leaves_no_transaction_open(): void
    {
        $this->subject->applySchema(
            $this->pdo,
            [
                'CREATE TABLE first (id INTEGER)',
                'CREATE TABLE second (id INTEGER)',
            ],
        );

        self::assertSame(
            ['first', 'second'],
            $this->tableNames(),
        );
        self::assertTrue($this->subject->isOutsideTransaction($this->pdo));
    }

    public function test_applying_a_schema_that_fails_partway_applies_none_of_it(): void
    {
        $this->pdo->setAttribute(
            PDO::ATTR_ERRMODE,
            PDO::ERRMODE_EXCEPTION,
        );

        $refused = null;
        try {
            $this->subject->applySchema(
                $this->pdo,
                [
                    'CREATE TABLE first (id INTEGER)',
                    'CREATE TABLE first (id INTEGER)',
                ],
            );
        } catch (PDOException $e) {
            $refused = $e;
        }

        self::assertNotNull($refused);
        self::assertSame(
            [],
            $this->tableNames(),
        );
        self::assertTrue($this->subject->isOutsideTransaction($this->pdo));
    }

    /**
     * @return list<mixed>
     */
    private function tableNames(): array
    {
        $statement = $this->pdo->query("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name");
        self::assertNotFalse($statement);

        return array_values($statement->fetchAll(PDO::FETCH_COLUMN));
    }
}
