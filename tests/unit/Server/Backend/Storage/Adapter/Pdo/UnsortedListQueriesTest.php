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
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoEntryListDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\DescendantScope;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\ListColumns;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\MysqlDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ListQuerySpec;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ListScopeConditions;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ScopedListQuery;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\UnsortedListQueries;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SidecarLeaf;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\ListQueryFixtureTrait;

use function array_fill;
use function array_map;
use function array_values;
use function count;
use function implode;
use function range;
use function str_contains;
use function substr_count;

final class UnsortedListQueriesTest extends TestCase
{
    use ListQueryFixtureTrait;

    public function test_no_sort_keys_orders_by_the_entry_key(): void
    {
        $query = self::queries(new SqliteDialect())->entries(self::querySpec());

        self::assertStringEndsWith(
            'ORDER BY entry_id',
            $query->sql,
        );
        self::assertSame(
            [],
            $query->params,
        );
    }

    public function test_a_sorted_list_is_not_built_as_an_unsorted_walk(): void
    {
        $spec = new ListQuerySpec(
            scope: self::subtreeOf(),
            filter: null,
            limit: null,
            sortKeys: [self::spec(SortKey::ascending('cn'))],
        );

        $this->expectException(RuntimeException::class);

        self::queries(new SqliteDialect())->entries($spec);
    }

    public function test_streaming_subtree_pushes_limit_and_scope_into_the_sidecar_subquery(): void
    {
        $query = self::queries(new SqliteDialect())->entries(self::querySpec(
            scope: self::subtreeOf('ou=people,dc=foo,dc=bar'),
            filter: $this->sidecarLeaf(),
            limit: 500,
        ));

        self::assertStringContainsString(
            'SELECT DISTINCT s.owner_entry_id AS d',
            $query->sql,
        );
        self::assertStringContainsString(
            "AND (scope.lc_dn = ? OR scope.lc_dn LIKE ? ESCAPE '!')",
            $query->sql,
        );
        self::assertStringContainsString(
            'IN (SELECT t.d FROM (',
            $query->sql,
        );
        self::assertStringContainsString(
            'LIMIT ?',
            $query->sql,
        );
        // Ordered inside the candidate select too, so the limit there is spent in the same order the walk resumes in.
        self::assertStringContainsString(
            'ORDER BY s.owner_entry_id',
            $query->sql,
        );
        self::assertSame(
            ['smith', 'ou=people,dc=foo,dc=bar', '%,ou=people,dc=foo,dc=bar', 500],
            $query->params,
        );
    }

    public function test_streaming_root_query_omits_the_subtree_scope(): void
    {
        $query = self::queries(new SqliteDialect())->entries(self::querySpec(
            filter: $this->sidecarLeaf(),
            limit: 500,
        ));

        self::assertStringContainsString(
            'IN (SELECT t.d FROM (',
            $query->sql,
        );
        self::assertStringNotContainsString(
            'scope.lc_dn = ?',
            $query->sql,
        );
        self::assertSame(
            ['smith', 500],
            $query->params,
        );
    }

    public function test_a_streaming_query_can_take_long_when_its_filter_matches_many_entries(): void
    {
        $filter = $this->sidecarLeaf();
        $queries = self::queries(new SqliteDialect());

        self::assertSame(
            [false, true],
            array_map(
                static fn(SqlFilterResult $filter): bool => $queries->entries(self::querySpec(
                    scope: self::subtreeOf('ou=people,dc=foo,dc=bar'),
                    filter: $filter,
                    limit: 500,
                ))->isLong,
                [$filter, $filter->asBroad()],
            ),
        );
    }

    public function test_mysql_produces_the_same_streaming_shape(): void
    {
        $query = self::queries(new MysqlDialect())->entries(self::querySpec(
            scope: self::subtreeOf('ou=people,dc=foo,dc=bar'),
            filter: $this->sidecarLeaf(),
            limit: 500,
        ));

        self::assertStringContainsString(
            'SELECT DISTINCT s.owner_entry_id AS d',
            $query->sql,
        );
        self::assertStringContainsString(
            'IN (SELECT t.d FROM (',
            $query->sql,
        );
    }

    public function test_a_single_seek_reads_the_value_index_ahead_of_the_scope(): void
    {
        $sql = self::flat(self::queries(new SqliteDialect())->entries(self::querySpec(
            scope: self::subtreeOf('ou=people,dc=foo,dc=bar'),
            filter: $this->sidecarLeaf(),
            limit: 500,
        ))->sql);

        self::assertSame(
            [true, false],
            [
                str_contains(
                    $sql,
                    self::flat(<<<SQL
                        FROM entry_attribute_values s
                        CROSS JOIN entries scope ON scope.entry_id = s.owner_entry_id
                    SQL),
                ),
                str_contains(
                    $sql,
                    ' UNION ',
                ),
            ],
        );
    }

    public function test_mysql_pins_the_value_index_ahead_of_the_scope(): void
    {
        $sql = self::flat(self::queries(new MysqlDialect())->entries(self::querySpec(
            scope: self::subtreeOf('ou=people,dc=foo,dc=bar'),
            filter: $this->sidecarLeaf(),
            limit: 500,
        ))->sql);

        self::assertStringContainsString(
            self::flat(<<<SQL
                FROM entry_attribute_values s FORCE INDEX (idx_eav_attr_value)
                STRAIGHT_JOIN entries scope
            SQL),
            $sql,
        );
    }

    public function test_mysql_pins_the_value_index_with_no_scope_to_join(): void
    {
        $sql = self::flat(self::queries(new MysqlDialect())->entries(self::querySpec(
            filter: $this->sidecarLeaf(),
            limit: 500,
        ))->sql);

        self::assertSame(
            [true, false],
            [
                str_contains(
                    $sql,
                    'FROM entry_attribute_values s FORCE INDEX (idx_eav_attr_value) WHERE',
                ),
                str_contains(
                    $sql,
                    'STRAIGHT_JOIN',
                ),
            ],
        );
    }

    public function test_several_seeks_read_each_value_in_key_order_and_merge_them(): void
    {
        $query = self::queries(new SqliteDialect())->entries(self::querySpec(
            scope: self::subtreeOf('ou=people,dc=foo,dc=bar'),
            filter: $this->seekLeaf(
                'a',
                'b',
            ),
            limit: 500,
        )->resumingAfter(PageCursor::afterEntry(7)));
        $sql = self::flat($query->sql);

        self::assertSame(
            [
                2,
                true,
                [
                    'a',
                    'ou=people,dc=foo,dc=bar',
                    '%,ou=people,dc=foo,dc=bar',
                    7,
                    500,
                    'b',
                    'ou=people,dc=foo,dc=bar',
                    '%,ou=people,dc=foo,dc=bar',
                    7,
                    500,
                    500,
                ],
            ],
            [
                substr_count(
                    $sql,
                    'SELECT DISTINCT s.owner_entry_id AS d',
                ),
                str_contains(
                    $sql,
                    ') a0 UNION SELECT a1.d FROM (',
                ),
                $query->params,
            ],
        );
    }

    public function test_a_leaf_with_as_many_values_as_seeks_reads_each_on_its_own(): void
    {
        self::assertSame(
            UnsortedListQueries::MAX_SEEKS,
            $this->candidateSelectsFor(UnsortedListQueries::MAX_SEEKS),
        );
    }

    public function test_a_leaf_with_more_values_than_seeks_reads_them_in_one_select(): void
    {
        self::assertSame(
            1,
            $this->candidateSelectsFor(UnsortedListQueries::MAX_SEEKS + 1),
        );
    }

    public function test_null_limit_disables_the_streaming_fast_path(): void
    {
        $query = self::queries(new SqliteDialect())->entries(self::querySpec(
            scope: self::subtreeOf('ou=people,dc=foo,dc=bar'),
            filter: $this->sidecarLeaf(),
        ));

        self::assertStringNotContainsString(
            'SELECT t.d FROM (',
            $query->sql,
        );
    }

    public function test_absent_sidecar_condition_disables_the_streaming_fast_path(): void
    {
        $query = self::queries(new SqliteDialect())->entries(self::querySpec(
            scope: self::subtreeOf('ou=people,dc=foo,dc=bar'),
            filter: new SqlFilterResult(
                '(a) AND (b)',
                ['x', 'y'],
            ),
            limit: 500,
        ));

        self::assertStringNotContainsString(
            'SELECT t.d FROM (',
            $query->sql,
        );
        self::assertStringContainsString(
            ' LIMIT ?',
            $query->sql,
        );
        self::assertSame(
            ['x', 'y', 'ou=people,dc=foo,dc=bar', '%,ou=people,dc=foo,dc=bar', 500],
            $query->params,
        );
    }

    public function test_mysql_limits_the_matching_child_keys_before_reading_the_entries_in_order(): void
    {
        $spec = self::querySpec(
            scope: self::childrenOf(
                'ou=people,dc=foo,dc=bar',
                SubentryVisibility::Hide,
            ),
            filter: $this->sidecarLeaf(),
            limit: 100,
        )->resumingAfter(PageCursor::afterEntry(41));
        $query = self::queries(new MysqlDialect())->entries($spec);

        self::assertStringContainsString(
            self::flat(<<<SQL
                SELECT entry_id
                FROM entries
                WHERE lc_parent_dn_hash = UNHEX(SHA2(?, 256))
                  AND (EXISTS (
            SQL),
            self::flat($query->sql),
        );
        self::assertStringEndsWith(
            self::flat(<<<SQL
                AND entry_id > ?
                ORDER BY entry_id
                LIMIT ?) child_keys USING (entry_id)
                ORDER BY child_keys.entry_id
            SQL),
            self::flat($query->sql),
        );
        self::assertSame(
            ['ou=people,dc=foo,dc=bar', 'smith', 41, 100],
            $query->params,
        );
    }

    #[DataProvider('directChildReads')]
    public function test_a_child_list_reads_entries_directly_when_limiting_the_keys_cannot_help(
        PdoEntryListDialectInterface $dialect,
        ?int $limit,
    ): void {
        $query = self::queries($dialect)->entries(self::querySpec(
            scope: self::childrenOf(),
            limit: $limit,
        ));

        self::assertStringContainsString(
            "FROM entries WHERE {$dialect->dnIs('lc_parent_dn')} ORDER BY entry_id",
            self::flat($query->sql),
        );
        self::assertStringNotContainsString(
            'JOIN (',
            $query->sql,
        );
    }

    /**
     * @return iterable<string, array{PdoEntryListDialectInterface, ?int}>
     */
    public static function directChildReads(): iterable
    {
        yield 'small MySQL batch' => [
            new MysqlDialect(),
            99,
        ];
        yield 'unbounded MySQL read' => [
            new MysqlDialect(),
            null,
        ];
        yield 'bounded SQLite read' => [
            new SqliteDialect(),
            1000,
        ];
    }

    public function test_child_scope_disables_the_streaming_fast_path(): void
    {
        $query = self::queries(new SqliteDialect())->entries(self::querySpec(
            scope: self::childrenOf('ou=people,dc=foo,dc=bar'),
            filter: $this->sidecarLeaf(),
            limit: 500,
        ));

        self::assertStringNotContainsString(
            'SELECT t.d FROM (',
            $query->sql,
        );
    }

    public function test_child_scope_uses_the_correlated_exists_form(): void
    {
        $query = self::queries(new SqliteDialect())->entries(self::querySpec(
            scope: self::childrenOf('ou=people,dc=foo,dc=bar'),
            filter: $this->sidecarLeaf(),
            limit: 5001,
        ));

        self::assertStringContainsString(
            'lc_parent_dn = ?',
            $query->sql,
        );
        self::assertStringContainsString(
            'EXISTS (',
            $query->sql,
        );
        // The sidecar column is named apart from the outer one so this cannot bind to the inner scope.
        self::assertStringContainsString(
            's.owner_entry_id = entry_id',
            $query->sql,
        );
        self::assertStringNotContainsString(
            'entry_id IN (',
            $query->sql,
        );
    }

    public function test_child_scope_falls_back_to_the_in_form_without_a_correlated_form(): void
    {
        $query = self::queries(new SqliteDialect())->entries(self::querySpec(
            scope: self::childrenOf('ou=people,dc=foo,dc=bar'),
            filter: new SqlFilterResult(
                <<<SQL
                    entry_id IN (
                        SELECT s.owner_entry_id
                        FROM entry_attribute_values s
                        WHERE s.attr_name_lower = 'cn'
                    )
                SQL,
                [],
            ),
            limit: 5001,
        ));

        self::assertStringContainsString(
            'entry_id IN (',
            $query->sql,
        );
        self::assertStringNotContainsString(
            'EXISTS (',
            $query->sql,
        );
    }

    public function test_an_unfiltered_subtree_walks_the_stored_parent_links_for_its_keys_alone(): void
    {
        $query = self::queries(new SqliteDialect())->keys(
            new ListQuerySpec(
                scope: self::subtreeOf('ou=people,dc=foo,dc=bar'),
                filter: null,
                limit: null,
                after: PageCursor::afterEntry(41),
                columns: ListColumns::EntriesWithChildFlag,
            ),
            500,
        );

        self::assertStringContainsString(
            'WITH RECURSIVE subtree',
            $query->sql,
        );
        self::assertStringNotContainsString(
            'attributes',
            $query->sql,
        );
        self::assertStringNotContainsString(
            'has_children',
            $query->sql,
        );
        self::assertStringEndsWith(
            'WHERE entry_id > ? ORDER BY entry_id LIMIT ?',
            $query->sql,
        );
        self::assertSame(
            [
                'ou=people,dc=foo,dc=bar',
                41,
                500,
            ],
            $query->params,
        );
    }

    public function test_the_keys_of_a_streaming_list_are_its_candidates_alone(): void
    {
        $query = self::queries(new SqliteDialect())->keys(
            self::querySpec(
                scope: self::subtreeOf('ou=people,dc=foo,dc=bar'),
                filter: $this->sidecarLeaf()->asBroad(),
            ),
            500,
        );

        self::assertStringStartsWith(
            'SELECT DISTINCT s.owner_entry_id AS d',
            $query->sql,
        );
        self::assertSame(
            ['smith', 'ou=people,dc=foo,dc=bar', '%,ou=people,dc=foo,dc=bar', 500],
            $query->params,
        );
        self::assertTrue($query->isLong);
    }

    public function test_a_subtree_walked_by_its_parent_links_is_not_read_with_its_entries(): void
    {
        $this->expectException(RuntimeException::class);

        $spec = self::querySpec(self::subtreeOf('ou=people,dc=foo,dc=bar'));

        self::queries(new SqliteDialect())->entries($spec);
    }

    #[DataProvider('parentLinkWalks')]
    public function test_only_an_unfiltered_subtree_below_a_context_root_on_a_primary_walks_parent_links(
        DescendantScope $subtreeScope,
        ListQuerySpec $spec,
        bool $expected,
    ): void {
        self::assertSame(
            $expected,
            self::queries(
                new SqliteDialect(),
                $subtreeScope,
            )->walksParentLinks($spec),
        );
    }

    /**
     * @return iterable<string, array{DescendantScope, ListQuerySpec, bool}>
     */
    public static function parentLinkWalks(): iterable
    {
        $base = 'ou=people,dc=foo,dc=bar';

        yield 'unfiltered below a context root' => [
            DescendantScope::ParentLinks,
            self::querySpec(
                scope: self::subtreeOf($base),
                namingContext: self::partialContext(7),
            ),
            true,
        ];
        yield 'scoped by DN suffix' => [
            DescendantScope::DnSuffix,
            self::querySpec(self::subtreeOf($base)),
            false,
        ];
        yield 'filtered' => [
            DescendantScope::ParentLinks,
            self::querySpec(
                scope: self::subtreeOf($base),
                filter: new SqlFilterResult(
                    '1 = 1',
                    [],
                ),
            ),
            false,
        ];
        yield 'one level' => [
            DescendantScope::ParentLinks,
            self::querySpec(
                scope: self::childrenOf($base),
            ),
            false,
        ];
        yield 'from the root' => [
            DescendantScope::ParentLinks,
            self::querySpec(),
            false,
        ];
        yield 'at a context root' => [
            DescendantScope::ParentLinks,
            self::querySpec(
                scope: self::subtreeOf('dc=foo,dc=bar'),
                namingContext: self::wholeContext(7),
            ),
            false,
        ];
    }

    public function test_an_unfiltered_subtree_scoped_by_dn_suffix_matches_every_dn_ending_in_the_base(): void
    {
        $query = self::queries(
            new SqliteDialect(),
            DescendantScope::DnSuffix,
        )->entries(self::querySpec(self::subtreeOf('ou=people_a,dc=foo,dc=bar')));

        self::assertStringContainsString(
            "(lc_dn = ? OR lc_dn LIKE ? ESCAPE '!')",
            $query->sql,
        );
        self::assertStringNotContainsString(
            'WITH RECURSIVE',
            $query->sql,
        );
        self::assertSame(
            [
                'ou=people_a,dc=foo,dc=bar',
                '%,ou=people!_a,dc=foo,dc=bar',
            ],
            $query->params,
        );
    }

    public function test_a_filtered_subtree_search_prunes_to_its_naming_context(): void
    {
        $query = self::queries(new SqliteDialect())->entries(self::querySpec(
            scope: self::subtreeOf('dc=foo,dc=bar'),
            filter: $this->sidecarLeaf(),
            namingContext: self::partialContext(7),
        ));

        self::assertStringContainsString(
            'naming_context_id = ?',
            $query->sql,
        );
        self::assertContains(
            7,
            $query->params,
        );
    }

    public function test_a_bounded_filtered_subtree_search_prunes_its_candidates_to_the_naming_context(): void
    {
        $query = self::queries(new SqliteDialect())->entries(self::querySpec(
            scope: self::subtreeOf('dc=foo,dc=bar'),
            filter: $this->sidecarLeaf(),
            limit: 10,
            namingContext: self::partialContext(7),
        ));

        self::assertStringContainsString(
            'scope.naming_context_id = ?',
            $query->sql,
        );
        self::assertContains(
            7,
            $query->params,
        );
    }

    public function test_a_one_level_search_is_not_pruned_by_a_naming_context(): void
    {
        $query = self::queries(new SqliteDialect())->entries(self::querySpec(
            scope: self::childrenOf('dc=foo,dc=bar'),
            namingContext: self::partialContext(7),
        ));

        self::assertStringNotContainsString(
            'naming_context_id',
            $query->sql,
        );
    }

    public function test_a_bounded_scoped_search_seeks_its_candidate_values_within_the_naming_context(): void
    {
        $query = self::queries(new SqliteDialect())->entries(self::querySpec(
            scope: self::subtreeOf('dc=foo,dc=bar'),
            filter: $this->sidecarLeaf(),
            limit: 10,
            namingContext: self::partialContext(7),
        ));

        self::assertStringContainsString(
            's.value_lower = ? AND s.naming_context_id = ?',
            self::flat($query->sql),
        );
        self::assertSame(
            [
                'smith',
                7,
                'dc=foo,dc=bar',
                DescendantScope::DnSuffix->bindingFor('dc=foo,dc=bar'),
                7,
                10,
            ],
            $query->params,
        );
    }

    public function test_a_bounded_search_outside_any_naming_context_seeks_values_across_every_context(): void
    {
        $query = self::queries(new SqliteDialect())->entries(self::querySpec(
            filter: $this->sidecarLeaf(),
            limit: 10,
        ));

        self::assertStringNotContainsString(
            's.naming_context_id',
            $query->sql,
        );
    }

    public function test_mysql_pins_the_context_led_value_index_for_a_scoped_search(): void
    {
        $sql = self::flat(self::queries(new MysqlDialect())->entries(self::querySpec(
            scope: self::subtreeOf('ou=people,dc=foo,dc=bar'),
            filter: $this->sidecarLeaf(),
            limit: 500,
            namingContext: self::partialContext(7),
        ))->sql);

        self::assertStringContainsString(
            self::flat(<<<SQL
                FROM entry_attribute_values s FORCE INDEX (idx_eav_nc_value)
                STRAIGHT_JOIN entries scope
            SQL),
            $sql,
        );
    }

    public function test_a_filtered_subtree_search_at_its_naming_context_root_is_scoped_by_the_context_key_alone(): void
    {
        $query = self::queries(new SqliteDialect())->entries(self::querySpec(
            scope: self::subtreeOf('dc=foo,dc=bar'),
            filter: $this->sidecarLeaf(),
            namingContext: self::wholeContext(7),
        ));

        self::assertStringNotContainsString(
            'LIKE',
            $query->sql,
        );
        self::assertStringEndsWith(
            ' AND naming_context_id = ? ORDER BY entry_id',
            self::flat($query->sql),
        );
        self::assertSame(
            [
                'smith',
                7,
            ],
            $query->params,
        );
    }

    public function test_an_unfiltered_subtree_search_at_its_naming_context_root_reads_the_context_without_walking_the_tree(): void
    {
        $dialect = new SqliteDialect();
        $query = self::queries($dialect)->entries(self::querySpec(
            scope: self::subtreeOf(
                'dc=foo,dc=bar',
                SubentryVisibility::Hide,
            ),
            namingContext: self::wholeContext(7),
        ));

        self::assertSame(
            self::flat($dialect->queryFetchAll(ListColumns::Entries)
                . ' WHERE ' . $dialect->querySubentryCondition(
                    'entry_id',
                    true,
                )
                . ' AND naming_context_id = ? ORDER BY entry_id'),
            self::flat($query->sql),
        );
        self::assertSame(
            [7],
            $query->params,
        );
    }

    public function test_a_bounded_search_at_its_naming_context_root_reads_its_candidates_without_joining_the_entries(): void
    {
        $query = self::queries(new SqliteDialect())->entries(self::querySpec(
            scope: self::subtreeOf('dc=foo,dc=bar'),
            filter: $this->sidecarLeaf(),
            limit: 10,
            namingContext: self::wholeContext(7),
        ));

        self::assertStringNotContainsString(
            'entries scope',
            $query->sql,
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

    public function test_mysql_reads_a_context_roots_candidates_off_the_context_led_value_index_alone(): void
    {
        $sql = self::flat(self::queries(new MysqlDialect())->entries(self::querySpec(
            scope: self::subtreeOf('dc=foo,dc=bar'),
            filter: $this->sidecarLeaf(),
            limit: 500,
            namingContext: self::wholeContext(7),
        ))->sql);

        self::assertStringContainsString(
            'FROM entry_attribute_values s FORCE INDEX (idx_eav_nc_value) WHERE ',
            $sql,
        );
        self::assertStringNotContainsString(
            'STRAIGHT_JOIN',
            $sql,
        );
    }

    public function test_a_list_at_its_naming_context_root_resumes_past_its_cursor_after_the_context_key(): void
    {
        $query = self::queries(new SqliteDialect())->entries(self::querySpec(
            scope: self::subtreeOf('dc=foo,dc=bar'),
            limit: 10,
            namingContext: self::wholeContext(9),
        )->resumingAfter(PageCursor::afterEntry(7)));

        self::assertStringEndsWith(
            self::flat(<<<SQL
                WHERE naming_context_id = ?
                  AND entry_id > ?
                ORDER BY entry_id
                LIMIT ?
            SQL),
            self::flat($query->sql),
        );
        self::assertSame(
            [
                9,
                7,
                10,
            ],
            $query->params,
        );
    }

    public function test_a_bounded_search_at_its_naming_context_root_seeks_each_value_within_the_context_past_its_cursor(): void
    {
        $query = self::queries(new SqliteDialect())->entries(self::querySpec(
            scope: self::subtreeOf('dc=foo,dc=bar'),
            filter: $this->seekLeaf(
                'a',
                'b',
            ),
            limit: 10,
            namingContext: self::wholeContext(9),
        )->resumingAfter(PageCursor::afterEntry(7)));

        self::assertStringNotContainsString(
            'entries scope',
            $query->sql,
        );
        self::assertSame(
            [
                'a',
                9,
                7,
                10,
                'b',
                9,
                7,
                10,
                10,
            ],
            $query->params,
        );
    }

    public function test_a_search_below_its_naming_context_root_still_matches_the_dn_suffix(): void
    {
        $query = self::queries(new SqliteDialect())->entries(self::querySpec(
            scope: self::subtreeOf('ou=people,dc=foo,dc=bar'),
            filter: $this->sidecarLeaf(),
            namingContext: self::partialContext(7),
        ));

        self::assertSame(
            [
                'smith',
                'ou=people,dc=foo,dc=bar',
                DescendantScope::DnSuffix->bindingFor('ou=people,dc=foo,dc=bar'),
                7,
            ],
            $query->params,
        );
    }

    /**
     * The candidate selects a list over a leaf holding the given number of values is read with.
     */
    private function candidateSelectsFor(int $values): int
    {
        $leaf = $this->seekLeaf(...array_map(
            static fn(int $i): string => 'v' . $i,
            range(
                1,
                $values,
            ),
        ));

        return substr_count(
            self::flat(self::queries(new SqliteDialect())->entries(self::querySpec(
                filter: $leaf,
                limit: 500,
            ))->sql),
            'SELECT DISTINCT s.owner_entry_id AS d',
        );
    }

    private function seekLeaf(string ...$values): SqlFilterResult
    {
        $condition = "s.attr_name_lower = 'cn' AND s.value_lower = ?";
        $markers = implode(
            ', ',
            array_fill(
                0,
                count($values),
                '?',
            ),
        );

        return new SqlFilterResult(
            'unused',
            array_values($values),
            sidecarCondition: "s.attr_name_lower = 'cn' AND s.value_lower IN ($markers)",
            sidecarSeeks: array_values(array_map(
                static fn(string $value): SidecarLeaf => new SidecarLeaf(
                    $condition,
                    [$value],
                ),
                $values,
            )),
        );
    }

    private static function queries(
        PdoEntryListDialectInterface $dialect,
        DescendantScope $subtreeScope = DescendantScope::ParentLinks,
    ): UnsortedListQueries {
        $conditions = new ListScopeConditions($dialect);

        return new UnsortedListQueries(
            $dialect,
            new ScopedListQuery(
                $dialect,
                $conditions,
                $subtreeScope,
            ),
            $conditions,
        );
    }
}
