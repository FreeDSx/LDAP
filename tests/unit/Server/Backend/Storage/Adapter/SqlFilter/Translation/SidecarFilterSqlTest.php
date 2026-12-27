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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Pause\SqliteStatementPause;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterShapeKind;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation\SidecarFilterSql;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;

final class SidecarFilterSqlTest extends TestCase
{
    public function test_presence_scopes_value_set_only_when_reading_sets_whole(): void
    {
        $scoped = (new SidecarFilterSql(true))
            ->inContext(7)
            ->presence(
                ['cn'],
                true,
            );
        $unscopedSubject = new SidecarFilterSql(false);
        $unscoped = $unscopedSubject
            ->inContext(7)
            ->presence(
                ['cn'],
                false,
            );

        self::assertSame(
            $unscopedSubject,
            $unscopedSubject->inContext(7),
        );
        self::assertStringContainsString(
            "WHERE s.naming_context_id = 7 AND s.attr_name_lower = 'cn'",
            $scoped->sql,
        );
        self::assertTrue($scoped->isExact);
        self::assertSame(
            "s.attr_name_lower = 'cn'",
            $scoped->sidecarCondition,
        );
        self::assertStringNotContainsString(
            'naming_context_id',
            $unscoped->sql,
        );
        self::assertFalse($unscoped->isExact);
    }

    public function test_a_pause_comes_first_in_the_value_set_alone(): void
    {
        $result = (new SidecarFilterSql(
            true,
            pause: new SqliteStatementPause(new RecordingSleeper()),
        ))
            ->inContext(7)
            ->presence(
                ['cn'],
                true,
            );

        self::assertStringContainsString(
            "WHERE freedsx_pause() AND s.naming_context_id = 7 AND s.attr_name_lower = 'cn'",
            $result->sql,
        );
        self::assertSame(
            "s.attr_name_lower = 'cn'",
            $result->sidecarCondition,
        );
        self::assertStringNotContainsString(
            'freedsx_pause',
            $result->correlatedSql ?? '',
        );
    }

    public function test_value_pairs_sql_and_sidecar_condition_with_params(): void
    {
        $subject = new SidecarFilterSql(true);
        $result = $subject->value(
            ['cn'],
            's.value_lower >= ? AND s.value_lower < ?',
            ['al', 'am'],
            true,
        );

        self::assertStringContainsString(
            "WHERE s.attr_name_lower = 'cn' AND s.value_lower >= ? AND s.value_lower < ?",
            $result->sql,
        );
        self::assertSame(
            "s.attr_name_lower = 'cn' AND s.value_lower >= ? AND s.value_lower < ?",
            $result->sidecarCondition,
        );
        self::assertSame(
            ['al', 'am'],
            $result->params,
        );
        self::assertSame(
            FilterShapeKind::Leaf,
            $result->shape->kind,
        );
        self::assertNotNull($result->correlatedSql);
    }

    public function test_value_list_uses_equality_for_one_value_and_in_for_many(): void
    {
        $subject = new SidecarFilterSql(true);
        $single = $subject->valueList(
            ['cn'],
            ['alice'],
            true,
        );
        $multi = $subject->inContext(4)->valueList(
            ['cn'],
            ['alice', 'bob'],
            true,
        );

        self::assertSame(
            "s.attr_name_lower = 'cn' AND s.value_lower = ?",
            $single->sidecarCondition,
        );
        self::assertSame(
            'cn',
            $single->valuesOf,
        );
        self::assertCount(
            1,
            $single->sidecarSeeks,
        );
        self::assertStringContainsString(
            "WHERE s.naming_context_id = 4 AND s.attr_name_lower = 'cn' AND s.value_lower IN (?, ?)",
            $multi->sql,
        );
        self::assertSame(
            "s.attr_name_lower = 'cn' AND s.value_lower IN (?, ?)",
            $multi->sidecarCondition,
        );
        self::assertCount(
            2,
            $multi->sidecarSeeks,
        );
        self::assertSame(
            "s.attr_name_lower = 'cn' AND s.value_lower = ?",
            $multi->sidecarSeeks[1]->condition,
        );
        self::assertSame(
            ['bob'],
            $multi->sidecarSeeks[1]->params,
        );
    }

    public function test_value_list_for_multiple_attributes_omits_sidecar_seeks_and_joins_values_of(): void
    {
        $subject = new SidecarFilterSql(true);
        $result = $subject->valueList(
            ['name', 'cn'],
            ['alice'],
            true,
        );

        self::assertSame(
            "s.attr_name_lower IN ('name', 'cn') AND s.value_lower = ?",
            $result->sidecarCondition,
        );
        self::assertSame(
            'name,cn',
            $result->valuesOf,
        );
        self::assertSame(
            [],
            $result->sidecarSeeks,
        );
    }
}
