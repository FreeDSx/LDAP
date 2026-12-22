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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\ListColumns;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\MysqlDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SortKeySource;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SortKeySpec;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ListQuerySpec;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ListScopeConditions;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ScopedListQuery;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\SortedListQuery;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\SqlQuery;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\ListQueryFixtureTrait;

use function array_map;
use function array_values;

final class SortedListQueryTest extends TestCase
{
    use ListQueryFixtureTrait;

    private const OFFSET = 20;

    private const COUNT = 10;

    public function test_sqlite_ascending_orders_nulls_last_with_one_sort_param(): void
    {
        $query = self::rootQuery(
            new SqliteDialect(),
            null,
            SortKey::ascending('CN'),
        );

        self::assertStringContainsString(
            'ORDER BY',
            $query->sql,
        );
        self::assertStringContainsString(
            'ASC NULLS LAST',
            $query->sql,
        );
        self::assertSame(
            ['cn', self::COUNT, self::OFFSET],
            $query->params,
        );
    }

    public function test_sqlite_orders_a_numeric_key_as_a_number(): void
    {
        $query = self::sortedKeys(
            new SqliteDialect(),
            self::sortedBy(self::spec(
                SortKey::ascending('uidNumber'),
                numeric: true,
            )),
        );

        self::assertStringContainsString(
            'MIN(CAST(eav.value_lower AS INTEGER))',
            $query->sql,
        );
    }

    public function test_mysql_orders_a_numeric_key_as_a_number(): void
    {
        $query = self::sortedKeys(
            new MysqlDialect(),
            self::sortedBy(self::spec(
                SortKey::ascending('uidNumber'),
                numeric: true,
            )),
        );

        self::assertStringContainsString(
            'MIN(CAST(eav.value_lower AS DECIMAL(65,0)))',
            $query->sql,
        );
    }

    #[DataProvider('dialectProvider')]
    public function test_a_linked_key_orders_by_the_least_dn_its_links_name(PdoEntryListDialectInterface $dialect): void
    {
        $query = self::sortedKeys(
            $dialect,
            self::sortedBy(new SortKeySpec(
                'member',
                'ASC',
                source: SortKeySource::Links,
            )),
        );

        self::assertStringContainsString(
            self::flat(<<<SQL
                MIN((SELECT t.lc_dn
                     FROM entries t
                     WHERE t.entry_id = l.target_entry_id))
            SQL),
            $query->sql,
        );
        self::assertStringContainsString(
            'l.owner_entry_id =',
            $query->sql,
        );
        self::assertSame(
            ['member', self::COUNT, self::OFFSET],
            $query->params,
        );
    }

    #[DataProvider('dialectProvider')]
    public function test_a_backlink_key_orders_by_the_least_dn_of_the_entries_naming_it(
        PdoEntryListDialectInterface $dialect,
    ): void {
        $query = self::sortedKeys(
            $dialect,
            self::sortedBy(new SortKeySpec(
                'member',
                'DESC',
                source: SortKeySource::Backlinks,
            )),
        );

        self::assertStringContainsString(
            self::flat(<<<SQL
                MIN((SELECT o.lc_dn
                     FROM entries o
                     WHERE o.entry_id = l.owner_entry_id))
            SQL),
            $query->sql,
        );
        self::assertStringContainsString(
            'l.target_entry_id =',
            $query->sql,
        );
        self::assertSame(
            ['member', self::COUNT, self::OFFSET],
            $query->params,
        );
    }

    #[DataProvider('uidKeyProvider')]
    public function test_a_linked_key_whose_values_carry_a_uid_orders_by_the_dn_then_the_uid(
        PdoEntryListDialectInterface $dialect,
        string $key,
    ): void {
        $query = self::sortedKeys(
            $dialect,
            self::sortedBy(new SortKeySpec(
                'uidlink',
                'ASC',
                source: SortKeySource::LinksWithUid,
            )),
        );

        self::assertStringContainsString(
            "MIN($key)",
            $query->sql,
        );
    }

    /**
     * @return iterable<string, array{PdoEntryListDialectInterface, string}>
     */
    public static function uidKeyProvider(): iterable
    {
        $dn = self::flat(<<<SQL
            (SELECT t.lc_dn
             FROM entries t
             WHERE t.entry_id = l.target_entry_id)
        SQL);

        yield 'sqlite' => [
            new SqliteDialect(),
            "$dn || l.target_uid",
        ];
        yield 'mysql' => [
            new MysqlDialect(),
            "CONCAT($dn, l.target_uid)",
        ];
    }

    #[DataProvider('dialectProvider')]
    public function test_a_sort_breaks_ties_by_the_entry_key(PdoEntryListDialectInterface $dialect): void
    {
        $query = self::rootQuery(
            $dialect,
            null,
            SortKey::descending('cn'),
        );

        self::assertStringEndsWith(
            ', entry_id LIMIT ? OFFSET ?',
            $query->sql,
        );
    }

    /**
     * @return iterable<string, array{PdoEntryListDialectInterface}>
     */
    public static function dialectProvider(): iterable
    {
        yield 'sqlite' => [
            new SqliteDialect(),
        ];
        yield 'mysql' => [
            new MysqlDialect(),
        ];
    }

    public function test_sqlite_descending_orders_nulls_first_with_one_sort_param(): void
    {
        $query = self::rootQuery(
            new SqliteDialect(),
            null,
            SortKey::descending('cn'),
        );

        self::assertStringContainsString(
            'DESC NULLS FIRST',
            $query->sql,
        );
        self::assertSame(
            ['cn', self::COUNT, self::OFFSET],
            $query->params,
        );
    }

    public function test_mysql_ascending_projects_the_key_once_and_orders_nulls_last(): void
    {
        $query = self::rootQuery(
            new MysqlDialect(),
            null,
            SortKey::ascending('cn'),
        );

        self::assertStringContainsString(
            'AS __sk0',
            $query->sql,
        );
        self::assertStringContainsString(
            'ORDER BY __sk0 IS NULL ASC, __sk0 ASC',
            $query->sql,
        );
        self::assertSame(
            ['cn', self::COUNT, self::OFFSET],
            $query->params,
        );
    }

    public function test_mysql_descending_projects_the_key_once_and_orders_nulls_first(): void
    {
        $query = self::rootQuery(
            new MysqlDialect(),
            null,
            SortKey::descending('cn'),
        );

        self::assertStringContainsString(
            'ORDER BY __sk0 IS NULL DESC, __sk0 DESC',
            $query->sql,
        );
        self::assertSame(
            ['cn', self::COUNT, self::OFFSET],
            $query->params,
        );
    }

    public function test_mysql_multi_key_projects_each_key_and_orders_in_sequence(): void
    {
        $query = self::rootQuery(
            new MysqlDialect(),
            null,
            SortKey::ascending('sn'),
            SortKey::descending('cn'),
        );

        self::assertStringContainsString(
            'ORDER BY __sk0 IS NULL ASC, __sk0 ASC, __sk1 IS NULL DESC, __sk1 DESC',
            $query->sql,
        );
        self::assertSame(
            ['sn', 'cn', self::COUNT, self::OFFSET],
            $query->params,
        );
    }

    public function test_mysql_sort_params_bind_before_the_base_query_params(): void
    {
        $query = self::rootQuery(
            new MysqlDialect(),
            new SqlFilterResult(
                'eav.value_lower = ?',
                ['smith'],
            ),
            SortKey::ascending('sn'),
        );

        // The projected sort key precedes the nested base query, so its param binds first.
        self::assertStringContainsString(
            'FROM (',
            $query->sql,
        );
        self::assertSame(
            ['sn', 'smith', self::COUNT, self::OFFSET],
            $query->params,
        );
    }

    public function test_filter_params_precede_sort_params(): void
    {
        $query = self::rootQuery(
            new SqliteDialect(),
            new SqlFilterResult(
                'eav.value_lower = ?',
                ['smith'],
            ),
            SortKey::ascending('sn'),
        );

        self::assertSame(
            ['smith', 'sn', self::COUNT, self::OFFSET],
            $query->params,
        );
    }

    #[DataProvider('listsSortedByKey')]
    public function test_sorted_keys_carry_no_stored_attributes_or_child_flag(
        PdoEntryListDialectInterface $dialect,
        ListQuerySpec $spec,
    ): void {
        $query = self::sortedKeys(
            $dialect,
            $spec,
        );

        self::assertStringNotContainsString(
            'attributes',
            $query->sql,
        );
        self::assertStringNotContainsString(
            'has_children',
            $query->sql,
        );
        self::assertDoesNotMatchRegularExpression(
            '/\bdn\b/',
            $query->sql,
        );
    }

    /**
     * @return iterable<string, array{PdoEntryListDialectInterface, ListQuerySpec}>
     */
    public static function listsSortedByKey(): iterable
    {
        $sortKeys = [self::spec(SortKey::ascending('cn'))];
        $dialects = [
            'sqlite' => new SqliteDialect(),
            'mysql' => new MysqlDialect(),
        ];

        foreach ($dialects as $name => $dialect) {
            yield "$name: a subtree walked by its parent links" => [
                $dialect,
                new ListQuerySpec(
                    scope: self::subtreeOf('ou=people,dc=foo,dc=bar'),
                    filter: null,
                    limit: null,
                    sortKeys: $sortKeys,
                    columns: ListColumns::EntriesWithChildFlag,
                ),
            ];
            yield "$name: a filtered subtree" => [
                $dialect,
                new ListQuerySpec(
                    scope: self::subtreeOf('ou=people,dc=foo,dc=bar'),
                    filter: new SqlFilterResult(
                        <<<SQL
                            entry_id IN (
                                SELECT s.owner_entry_id
                                FROM entry_attribute_values s
                                WHERE s.value_lower = ?
                            )
                        SQL,
                        ['smith'],
                    ),
                    limit: null,
                    sortKeys: $sortKeys,
                    columns: ListColumns::EntriesWithChildFlag,
                ),
            ];
            yield "$name: one level" => [
                $dialect,
                new ListQuerySpec(
                    scope: self::childrenOf('ou=people,dc=foo,dc=bar'),
                    filter: null,
                    limit: null,
                    sortKeys: $sortKeys,
                    columns: ListColumns::EntriesWithChildFlag,
                ),
            ];
        }
    }

    public function test_sorted_keys_at_its_naming_context_root_are_scoped_by_the_context_key_alone(): void
    {
        $query = self::sortedKeys(
            new SqliteDialect(),
            new ListQuerySpec(
                scope: self::subtreeOf('dc=foo,dc=bar'),
                filter: $this->sidecarLeaf(),
                limit: null,
                sortKeys: [self::spec(SortKey::ascending('sn'))],
                namingContext: self::wholeContext(9),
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
                self::COUNT,
                self::OFFSET,
            ],
            $query->params,
        );
    }

    public function test_mysql_sorts_distinct_owners_at_the_context_root_after_excluding_subentries(): void
    {
        $query = self::sortedKeys(
            new MysqlDialect(),
            new ListQuerySpec(
                scope: self::subtreeOf(
                    'dc=foo,dc=bar',
                    SubentryVisibility::Hide,
                ),
                filter: $this->sidecarLeaf(),
                limit: null,
                sortKeys: [self::spec(SortKey::ascending('sn'))],
                namingContext: self::wholeContext(9),
            ),
        );

        self::assertStringContainsString(
            'SELECT DISTINCT s.owner_entry_id AS entry_id',
            $query->sql,
        );
        self::assertStringContainsString(
            's.owner_entry_id NOT IN',
            $query->sql,
        );
        self::assertStringNotContainsString(
            'FROM entries',
            $query->sql,
        );
        self::assertSame(
            [
                'sn',
                'smith',
                9,
                self::COUNT,
                self::OFFSET,
            ],
            $query->params,
        );
    }

    public function test_mysql_keeps_the_dn_check_for_an_inexact_sort_at_the_context_root(): void
    {
        $query = self::sortedKeys(
            new MysqlDialect(),
            new ListQuerySpec(
                scope: self::subtreeOf('dc=foo,dc=bar'),
                filter: $this->sidecarLeaf()->inexact(),
                limit: null,
                sortKeys: [self::spec(SortKey::ascending('sn'))],
                namingContext: self::wholeContext(9),
            ),
        );

        self::assertStringContainsString(
            'lc_dn LIKE ?',
            $query->sql,
        );
    }

    private static function rootQuery(
        PdoEntryListDialectInterface $dialect,
        ?SqlFilterResult $filter,
        SortKey ...$sortKeys,
    ): SqlQuery {
        return self::sortedKeys(
            $dialect,
            new ListQuerySpec(
                scope: self::subtreeOf(),
                filter: $filter,
                limit: null,
                sortKeys: array_values(array_map(
                    self::spec(...),
                    $sortKeys,
                )),
            ),
        );
    }

    private static function sortedBy(SortKeySpec $key): ListQuerySpec
    {
        return new ListQuerySpec(
            scope: self::subtreeOf(),
            filter: null,
            limit: null,
            sortKeys: [$key],
        );
    }

    private static function sortedKeys(
        PdoEntryListDialectInterface $dialect,
        ListQuerySpec $spec,
    ): SqlQuery {
        $query = new SortedListQuery(
            $dialect,
            new ScopedListQuery(
                $dialect,
                new ListScopeConditions($dialect),
            ),
        );

        return $query->keys(
            $spec,
            self::OFFSET,
            self::COUNT,
        );
    }
}
