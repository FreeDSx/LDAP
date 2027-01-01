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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\LockableTable;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\MysqlDialect;
use PDO;
use PDOStatement;
use PHPUnit\Framework\TestCase;

final class MysqlDialectTest extends TestCase
{
    public function test_entries_are_locked_in_the_order_of_their_hashed_DNs(): void
    {
        $statement = $this->createMock(PDOStatement::class);
        $statement->method('fetchAll')
            ->willReturn([]);
        $pdo = $this->createStub(PDO::class);
        $pdo->method('prepare')
            ->willReturn($statement);

        $statement->expects(self::once())
            ->method('execute')
            ->with([
                'ou=b,dc=foo,dc=bar',
                'ou=c,dc=foo,dc=bar',
                'ou=a,dc=foo,dc=bar',
            ]);

        (new MysqlDialect())->lockRowForWrite(
            $pdo,
            LockableTable::Entries,
            [
                'ou=a,dc=foo,dc=bar',
                'ou=b,dc=foo,dc=bar',
                'ou=c,dc=foo,dc=bar',
            ],
        );
    }
}
