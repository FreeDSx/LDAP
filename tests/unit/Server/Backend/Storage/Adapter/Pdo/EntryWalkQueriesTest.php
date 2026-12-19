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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoEntryListDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\MysqlDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryWalkQueries;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ListScopeConditions;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterShape;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SidecarLeaf;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\ListQueryFixtureTrait;

final class EntryWalkQueriesTest extends TestCase
{
    use ListQueryFixtureTrait;

    public function test_an_entry_walk_checks_each_entry_in_key_order_up_to_its_boundary(): void
    {
        $queries = self::queries(new SqliteDialect());
        $query = $queries->entries(
            $queries->perRowCheck(self::leaf()),
            self::querySpec(
                scope: self::subtreeOf('ou=people,dc=foo,dc=bar'),
                limit: 500,
            )->resumingAfter(PageCursor::afterEntry(7)),
            20,
        );

        self::assertSame(
            [
                self::flat(<<<SQL
                    SELECT entry_id, lc_dn, dn, attributes
                    FROM entries
                    WHERE (EXISTS (
                        SELECT 1
                        FROM entry_attribute_values s
                        WHERE s.owner_entry_id = entry_id
                          AND s.attr_name_lower = 'cn'
                          AND s.value_lower = ?))
                      AND (lc_dn = ? OR lc_dn LIKE ? ESCAPE '!')
                      AND entry_id > ?
                      AND entry_id <= ?
                    ORDER BY entry_id
                    LIMIT ?
                SQL),
                [
                    'smith',
                    'ou=people,dc=foo,dc=bar',
                    '%,ou=people,dc=foo,dc=bar',
                    7,
                    20,
                    500,
                ],
            ],
            [
                self::flat($query->sql),
                $query->params,
            ],
        );
    }

    public function test_a_walk_excludes_reserved_subtrees_and_subentries_before_limiting_the_batch(): void
    {
        $queries = self::queries(new SqliteDialect());
        $query = $queries->entries(
            $queries->perRowCheck(self::leaf()),
            self::querySpec(
                scope: new ListScope(
                    new Dn(''),
                    subtree: true,
                    subentries: SubentryVisibility::Hide,
                    excludedSuffixes: [new Dn('dc=private')],
                ),
                limit: 10,
            ),
            null,
        );

        self::assertStringContainsString(
            self::flat(<<<SQL
                AND lc_dn <> ?
                AND lc_dn NOT LIKE ? ESCAPE '!'
                AND entry_id NOT IN (
            SQL),
            self::flat($query->sql),
        );
        self::assertSame(
            ['smith', 'dc=private', '%,dc=private', 10],
            $query->params,
        );
    }

    public function test_only_sqlite_walks_a_composite_filter_with_a_correlated_check(): void
    {
        $leaf = $this->sidecarLeaf();
        $filter = new SqlFilterResult(
            "NOT ($leaf->sql)",
            $leaf->params,
            shape: FilterShape::not($leaf->shape),
            correlatedSql: "NOT ($leaf->correlatedSql)",
        );
        $check = self::queries(new SqliteDialect())->compositeCheck($filter);

        self::assertNotNull($check);
        self::assertSame(
            [$filter->correlatedSql, $filter->params],
            [$check->sql, $check->params],
        );
        self::assertNull(self::queries(new MysqlDialect())->compositeCheck($filter));
    }

    public function test_mysql_keeps_a_leaf_checked_against_each_entry_in_turn(): void
    {
        $check = self::queries(new MysqlDialect())->perRowCheck(new SidecarLeaf(
            "s.attr_name_lower = 'cn'",
            [],
        ));

        self::assertStringContainsString(
            'SELECT /*+ NO_SEMIJOIN() */ 1',
            self::flat($check->sql),
        );
    }

    public function test_a_walk_boundary_lies_its_budget_past_the_cursor(): void
    {
        $queries = self::queries(new SqliteDialect());
        $resumed = $queries->boundary(
            PageCursor::afterEntry(7),
            15,
        );
        $first = $queries->boundary(
            null,
            15,
        );

        self::assertSame(
            [
                [
                    self::flat(<<<SQL
                        SELECT entry_id
                        FROM entries
                        WHERE entry_id > ?
                        ORDER BY entry_id
                        LIMIT 1 OFFSET ?
                    SQL),
                    [7, 14],
                ],
                [
                    self::flat(<<<SQL
                        SELECT entry_id
                        FROM entries
                        ORDER BY entry_id
                        LIMIT 1 OFFSET ?
                    SQL),
                    [14],
                ],
            ],
            [
                [$resumed->sql, $resumed->params],
                [$first->sql, $first->params],
            ],
        );
    }

    public function test_a_leaf_count_binds_its_cap(): void
    {
        $query = self::queries(new SqliteDialect())->leafCount(
            self::leaf()->rows(),
            128,
        );

        self::assertSame(
            [
                self::flat(<<<SQL
                    SELECT COUNT(*)
                    FROM (SELECT 1
                          FROM entry_attribute_values s
                          WHERE s.attr_name_lower = 'cn'
                            AND s.value_lower = ?
                          LIMIT ?) probe
                SQL),
                ['smith', 128],
            ],
            [
                $query->sql,
                $query->params,
            ],
        );
    }

    public function test_an_entry_walk_at_its_naming_context_root_checks_only_the_context_key_up_to_its_boundary(): void
    {
        $queries = self::queries(new SqliteDialect());
        $query = $queries->entries(
            $queries->perRowCheck(self::leaf()),
            self::querySpec(
                scope: self::subtreeOf('dc=foo,dc=bar'),
                limit: 500,
                namingContext: self::wholeContext(9),
            )->resumingAfter(PageCursor::afterEntry(7)),
            20,
        );

        self::assertSame(
            [
                self::flat(<<<SQL
                    SELECT entry_id, lc_dn, dn, attributes
                    FROM entries
                    WHERE (EXISTS (
                        SELECT 1
                        FROM entry_attribute_values s
                        WHERE s.owner_entry_id = entry_id
                          AND s.attr_name_lower = 'cn'
                          AND s.value_lower = ?))
                      AND naming_context_id = ?
                      AND entry_id > ?
                      AND entry_id <= ?
                    ORDER BY entry_id
                    LIMIT ?
                SQL),
                [
                    'smith',
                    9,
                    7,
                    20,
                    500,
                ],
            ],
            [
                self::flat($query->sql),
                $query->params,
            ],
        );
    }

    private static function leaf(): SidecarLeaf
    {
        return new SidecarLeaf(
            "s.attr_name_lower = 'cn' AND s.value_lower = ?",
            ['smith'],
        );
    }

    private static function queries(PdoEntryListDialectInterface $dialect): EntryWalkQueries
    {
        return new EntryWalkQueries(
            $dialect,
            new ListScopeConditions($dialect),
        );
    }
}
