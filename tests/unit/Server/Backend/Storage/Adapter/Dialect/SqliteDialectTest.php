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
}
