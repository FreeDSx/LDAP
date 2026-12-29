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

use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoEntryListDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\DescendantScope;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\MysqlDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SortKeySpec;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ListCountQueries;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ListScopeConditions;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ScopedListQuery;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\SortBoundary;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\ListQueryFixtureTrait;

final class ListCountQueriesTest extends TestCase
{
    use ListQueryFixtureTrait;

    public function test_a_count_reads_the_scoped_and_filtered_rows_unordered_and_no_further_than_its_limit(): void
    {
        $query = self::queries(new SqliteDialect())->listed(self::querySpec(
            scope: self::subtreeOf('dc=foo,dc=bar'),
            filter: $this->sidecarLeaf(),
            limit: 10,
        ));

        self::assertStringStartsWith(
            'SELECT COUNT(*) FROM (',
            $query->sql,
        );
        self::assertStringEndsWith(
            ' LIMIT ?) listed',
            $query->sql,
        );
        self::assertStringNotContainsString(
            'ORDER BY',
            $query->sql,
        );
        self::assertSame(
            [
                'smith',
                'dc=foo,dc=bar',
                DescendantScope::DnSuffix->bindingFor('dc=foo,dc=bar'),
                10,
            ],
            $query->params,
        );
    }

    public function test_a_count_can_take_long(): void
    {
        $queries = self::queries(new SqliteDialect());

        self::assertTrue($queries->listed(self::querySpec())->isLong);
        self::assertTrue($queries->ahead(
            self::querySpec(),
            new SortBoundary(
                self::spec(SortKey::ascending('sn')),
                'smith',
            ),
        )->isLong);
    }

    public function test_an_ahead_count_binds_the_list_then_the_key_then_the_boundary_and_orders_nothing(): void
    {
        $query = self::queries(new SqliteDialect())->ahead(
            self::querySpec(
                scope: self::subtreeOf('dc=foo,dc=bar'),
                filter: $this->sidecarLeaf(),
            ),
            new SortBoundary(
                self::spec(SortKey::ascending('sn')),
                'smith',
            ),
        );

        self::assertStringNotContainsString(
            'ORDER BY',
            $query->sql,
        );
        self::assertSame(
            [
                'smith',
                'dc=foo,dc=bar',
                DescendantScope::DnSuffix->bindingFor('dc=foo,dc=bar'),
                'sn',
                'smith',
            ],
            $query->params,
        );
    }

    #[DataProvider('aheadConditions')]
    public function test_an_ahead_count_compares_the_key_as_the_sort_orders_it(
        PdoEntryListDialectInterface $dialect,
        SortKeySpec $primary,
        string $condition,
    ): void {
        $query = self::queries($dialect)->ahead(
            self::querySpec(),
            new SortBoundary(
                $primary,
                '7',
            ),
        );

        self::assertStringContainsString(
            $condition,
            $query->sql,
        );
    }

    /**
     * @return iterable<string, array{PdoEntryListDialectInterface, SortKeySpec, string}>
     */
    public static function aheadConditions(): iterable
    {
        yield 'ascending values' => [
            new SqliteDialect(),
            self::spec(SortKey::ascending('sn')),
            'WHERE __k < ?',
        ];
        yield 'descending values, missing ones first' => [
            new MysqlDialect(),
            self::spec(SortKey::descending('sn')),
            'WHERE COALESCE(__k > ?, 1)',
        ];
        yield 'sqlite integers' => [
            new SqliteDialect(),
            self::spec(
                SortKey::ascending('uidNumber'),
                numeric: true,
            ),
            'WHERE __k < CAST(? AS INTEGER)',
        ];
        yield 'mysql integers' => [
            new MysqlDialect(),
            self::spec(
                SortKey::descending('uidNumber'),
                numeric: true,
            ),
            'WHERE COALESCE(__k > CAST(? AS DECIMAL(65,0)), 1)',
        ];
    }

    public function test_mysql_limits_the_distinct_owners_it_counts_at_the_context_root(): void
    {
        $query = self::queries(new MysqlDialect())->listed(self::querySpec(
            scope: self::subtreeOf('dc=foo,dc=bar'),
            filter: $this->sidecarLeaf(),
            limit: 10,
            namingContext: self::wholeContext(7),
        ));

        self::assertSame(
            self::flat(<<<SQL
                SELECT COUNT(*) FROM (SELECT DISTINCT s.owner_entry_id AS entry_id
                FROM entry_attribute_values s
                WHERE (s.attr_name_lower = 'cn' AND s.value_lower = ?)
                  AND s.naming_context_id = ?
                LIMIT ?) listed
                SQL),
            self::flat($query->sql),
        );
        self::assertSame(
            [
                'smith',
                7,
                10,
            ],
            $query->params,
        );
    }

    public function test_mysql_reads_an_unfiltered_list_at_its_naming_context_root_by_the_context_key_alone(): void
    {
        $query = self::queries(new MysqlDialect())->listed(self::querySpec(
            scope: self::subtreeOf('dc=foo,dc=bar'),
            namingContext: self::wholeContext(7),
        ));

        self::assertStringNotContainsString(
            'WITH RECURSIVE',
            $query->sql,
        );
        self::assertSame(
            [7],
            $query->params,
        );
    }

    public function test_an_ahead_count_at_its_naming_context_root_binds_the_context_key_in_place_of_the_dn_suffix(): void
    {
        $query = self::queries(new SqliteDialect())->ahead(
            self::querySpec(
                scope: self::subtreeOf('dc=foo,dc=bar'),
                filter: $this->sidecarLeaf(),
                namingContext: self::wholeContext(9),
            ),
            new SortBoundary(
                self::spec(SortKey::ascending('sn')),
                'smith',
            ),
        );

        self::assertStringNotContainsString(
            'LIKE',
            $query->sql,
        );
        self::assertSame(
            [
                'smith',
                9,
                'sn',
                'smith',
            ],
            $query->params,
        );
    }

    public function test_mysql_counts_distinct_owners_ahead_of_a_boundary_at_the_context_root(): void
    {
        $query = self::queries(new MysqlDialect())->ahead(
            self::querySpec(
                scope: self::subtreeOf('dc=foo,dc=bar'),
                filter: $this->sidecarLeaf(),
                namingContext: self::wholeContext(9),
            ),
            new SortBoundary(
                self::spec(SortKey::ascending('sn')),
                'smith',
            ),
        );

        self::assertStringContainsString(
            'WITH __base AS (SELECT DISTINCT s.owner_entry_id AS entry_id',
            $query->sql,
        );
        self::assertSame(
            [
                'smith',
                9,
                'sn',
                'smith',
            ],
            $query->params,
        );
    }

    private static function queries(PdoEntryListDialectInterface $dialect): ListCountQueries
    {
        return new ListCountQueries(
            $dialect,
            new ScopedListQuery(
                $dialect,
                new ListScopeConditions($dialect),
            ),
        );
    }
}
