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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterShape;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterShapeKind;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation\SqlFilterComposite;
use PHPUnit\Framework\TestCase;

final class SqlFilterCompositeTest extends TestCase
{
    public function test_or_all_returns_null_single_or_combined_or(): void
    {
        $first = new SqlFilterResult(
            'a = ?',
            ['1'],
            correlatedSql: 'a = ?',
        );
        $second = new SqlFilterResult(
            'b = ?',
            ['2'],
            correlatedSql: 'b = ?',
        );

        self::assertNull(SqlFilterComposite::orAll([]));
        self::assertSame(
            $first,
            SqlFilterComposite::orAll([$first]),
        );

        $combined = SqlFilterComposite::orAll([
            $first,
            $second,
        ]);

        self::assertNotNull($combined);
        self::assertSame(
            '(a = ?) OR (b = ?)',
            $combined->sql,
        );
        self::assertSame(
            ['1', '2'],
            $combined->params,
        );
        self::assertSame(
            FilterShapeKind::Any,
            $combined->shape->kind,
        );
    }

    public function test_deduplicate_parameterless_collapses_identical_sql_and_downgrades_exactness(): void
    {
        $exact = new SqlFilterResult(
            'p = 1',
            [],
            isExact: true,
            shape: FilterShape::check(),
        );
        $inexact = new SqlFilterResult(
            'p = 1',
            [],
            isExact: false,
            shape: FilterShape::check(),
        );
        $parameterized = new SqlFilterResult(
            'x = ?',
            ['a'],
        );

        $deduplicated = SqlFilterComposite::deduplicateParameterless([
            $exact,
            $parameterized,
            $inexact,
            $parameterized,
        ]);

        self::assertCount(
            3,
            $deduplicated,
        );
        self::assertFalse($deduplicated[0]->isExact);
        self::assertSame(
            $parameterized,
            $deduplicated[1],
        );
        self::assertSame(
            $parameterized,
            $deduplicated[2],
        );
    }
}
