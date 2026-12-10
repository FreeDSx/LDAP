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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Dialect;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Dialect\MysqlFilterDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Dialect\SqliteFilterDialect;
use PHPUnit\Framework\TestCase;

use function str_repeat;

final class SqlFilterDialectTest extends TestCase
{
    public function test_sqlite_dialect_formats_integer_cast_and_bound(): void
    {
        $subject = new SqliteFilterDialect();

        self::assertSame(
            'CAST(s.value_lower AS INTEGER)',
            $subject->castToNumeric('s.value_lower'),
        );
        self::assertSame(
            '9223372036854775807',
            $subject->numericCastBound(),
        );
    }

    public function test_sqlite_dialect_formats_byte_range_prefix_condition_and_params(): void
    {
        $subject = new SqliteFilterDialect();

        self::assertSame(
            's.value_lower >= ? AND s.value_lower < ?',
            $subject->prefixCondition('s.value_lower'),
        );
        self::assertSame(
            ['ab', 'ac'],
            $subject->prefixParams('ab'),
        );
    }

    public function test_mysql_dialect_formats_decimal_cast_and_bound(): void
    {
        $subject = new MysqlFilterDialect();

        self::assertSame(
            'CAST(s.value_lower AS DECIMAL(65,0))',
            $subject->castToNumeric('s.value_lower'),
        );
        self::assertSame(
            str_repeat(
                '9',
                65,
            ),
            $subject->numericCastBound(),
        );
    }

    public function test_mysql_dialect_formats_escaped_like_prefix_condition_and_params(): void
    {
        $subject = new MysqlFilterDialect();

        self::assertSame(
            "s.value_lower LIKE ? ESCAPE '!'",
            $subject->prefixCondition('s.value_lower'),
        );
        self::assertSame(
            ['100!%!_!!%'],
            $subject->prefixParams('100%_!'),
        );
    }
}
