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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\MysqlDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use PHPUnit\Framework\TestCase;

use function str_contains;
use function substr_count;

final class PdoSidecarDialectTest extends TestCase
{
    public function test_mysql_deletes_index_values_found_through_the_index_by_their_bytes(): void
    {
        $sql = (new MysqlDialect())->querySidecarDeleteValues(2);

        self::assertSame(
            [true, true],
            [
                str_contains(
                    $sql,
                    'AND (attr_name_lower, value_lower) IN ((?, ?), (?, ?))',
                ),
                str_contains(
                    $sql,
                    'AND (attr_name_lower, CAST(value_lower AS BINARY)) IN ((?, CAST(? AS BINARY)), (?, CAST(? AS BINARY)))',
                ),
            ],
        );
    }

    public function test_each_dialect_binds_the_owner_and_every_pair_twice(): void
    {
        self::assertSame(
            [13, 13],
            [
                substr_count(
                    (new SqliteDialect())->querySidecarDeleteValues(3),
                    '?',
                ),
                substr_count(
                    (new MysqlDialect())->querySidecarDeleteValues(3),
                    '?',
                ),
            ],
        );
    }
}
