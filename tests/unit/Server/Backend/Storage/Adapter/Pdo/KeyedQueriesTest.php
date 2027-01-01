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

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoEntryListDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\ListColumns;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\MysqlDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\KeyedQueries;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ListQuerySpec;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ListScopeConditions;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\ListQueryFixtureTrait;

use function array_fill;
use function array_slice;
use function count;
use function range;

final class KeyedQueriesTest extends TestCase
{
    use ListQueryFixtureTrait;

    #[DataProvider('scopesReadByKey')]
    public function test_entries_read_by_key_are_scoped_again_on_each_row(
        ListQuerySpec $spec,
        string $expectedScope,
        string|int ...$expectedParams,
    ): void {
        $query = self::queries(new SqliteDialect())->entries(
            $spec,
            [7],
        );

        self::assertStringContainsString(
            $expectedScope,
            $query->sql,
        );
        self::assertStringNotContainsString(
            'WITH RECURSIVE',
            $query->sql,
        );
        self::assertSame(
            $expectedParams,
            $query->params,
        );
    }

    /**
     * @return iterable<string, list<ListQuerySpec|string|int>>
     */
    public static function scopesReadByKey(): iterable
    {
        $keys = array_fill(
            0,
            8,
            7,
        );

        yield 'a subtree' => [
            self::querySpec(self::subtreeOf('ou=people,dc=foo,dc=bar')),
            "AND (lc_dn = ? OR lc_dn LIKE ? ESCAPE '!')",
            ...$keys,
            'ou=people,dc=foo,dc=bar',
            '%,ou=people,dc=foo,dc=bar',
        ];
        yield 'one level' => [
            self::querySpec(
                scope: self::childrenOf('ou=people,dc=foo,dc=bar'),
            ),
            'AND lc_parent_dn = ?',
            ...$keys,
            'ou=people,dc=foo,dc=bar',
        ];
        yield 'the whole tree' => [
            self::querySpec(),
            'WHERE entry_id IN (?, ?, ?, ?, ?, ?, ?, ?)',
            ...$keys,
        ];
    }

    public function test_entries_read_by_key_are_filtered_again_by_an_exact_filters_correlated_form(): void
    {
        $query = self::queries(new SqliteDialect())->entries(
            self::querySpec(filter: $this->sidecarLeaf()),
            [7],
        );

        self::assertStringEndsWith(
            self::flat(<<<SQL
                AND (EXISTS (
                    SELECT 1
                    FROM entry_attribute_values s
                    WHERE s.owner_entry_id = entry_id
                      AND s.attr_name_lower = 'cn'
                      AND s.value_lower = ?))
            SQL),
            self::flat($query->sql),
        );
        self::assertSame(
            'smith',
            $query->params[8],
        );
    }

    public function test_entries_read_by_key_leave_a_filter_that_is_not_exact_to_each_entry_read(): void
    {
        $query = self::queries(new SqliteDialect())->entries(
            self::querySpec(filter: new SqlFilterResult(
                <<<SQL
                    entry_id IN (
                        SELECT f.rowid
                        FROM entry_attribute_fts f
                        WHERE f.value MATCH ?
                    )
                SQL,
                ['smith'],
                isExact: false,
            )),
            [7],
        );

        self::assertSame(
            [
                self::flat(<<<SQL
                    SELECT entry_id, lc_dn, dn, attributes
                    FROM entries
                    WHERE entry_id IN (?, ?, ?, ?, ?, ?, ?, ?)
                SQL),
                8,
            ],
            [
                self::flat($query->sql),
                count($query->params),
            ],
        );
    }

    #[DataProvider('subentryVisibilitiesReadByKey')]
    public function test_entries_read_by_key_check_subentry_visibility_again(
        SubentryVisibility $subentries,
        string $expectedCondition,
    ): void {
        $query = self::queries(new SqliteDialect())->entries(
            self::querySpec(self::subtreeOf(subentries: $subentries)),
            [7],
        );

        self::assertStringEndsWith(
            ' ' . $expectedCondition,
            self::flat($query->sql),
        );
    }

    /**
     * @return iterable<string, array{SubentryVisibility, non-empty-string}>
     */
    public static function subentryVisibilitiesReadByKey(): iterable
    {
        $subentries = self::flat(<<<SQL
            (
                SELECT sub.owner_entry_id
                FROM entry_attribute_values sub
                WHERE sub.attr_name_lower = 'objectclass'
                  AND sub.value_lower = 'subentry'
            )
        SQL);

        yield 'subentries hidden' => [
            SubentryVisibility::Hide,
            'AND entry_id NOT IN ' . $subentries,
        ];
        yield 'subentries only' => [
            SubentryVisibility::Only,
            'AND entry_id IN ' . $subentries,
        ];
        yield 'every entry' => [
            SubentryVisibility::All,
            'WHERE entry_id IN (?, ?, ?, ?, ?, ?, ?, ?)',
        ];
    }

    #[DataProvider('dialectProvider')]
    public function test_entries_read_by_key_carry_the_child_flag_when_asked(
        PdoEntryListDialectInterface $dialect,
    ): void {
        $query = self::queries($dialect)->entries(
            new ListQuerySpec(
                scope: self::subtreeOf(),
                filter: null,
                limit: null,
                columns: ListColumns::EntriesWithChildFlag,
            ),
            [7],
        );

        self::assertStringStartsWith(
            self::flat(<<<SQL
                SELECT entry_id, lc_dn, dn, attributes,
                    EXISTS (
                        SELECT 1
                        FROM entries child
                        WHERE {$dialect->dnKey('child.lc_parent_dn')} = {$dialect->dnKey('entries.lc_dn')}) AS has_children
                FROM entries
                WHERE entry_id IN (
            SQL),
            self::flat($query->sql),
        );
    }

    #[DataProvider('keyReadSizes')]
    public function test_entries_read_by_key_pad_the_keys_to_a_few_read_sizes(
        int $keys,
        int $expectedMarkers,
    ): void {
        $query = self::queries(new SqliteDialect())->entries(
            self::querySpec(),
            range(
                1,
                $keys,
            ),
        );

        self::assertCount(
            $expectedMarkers,
            $query->params,
        );
    }

    /**
     * @return iterable<string, array{int, int}>
     */
    public static function keyReadSizes(): iterable
    {
        yield 'one key' => [
            1,
            8,
        ];
        yield 'a full smallest read' => [
            8,
            8,
        ];
        yield 'one past the smallest read' => [
            9,
            64,
        ];
        yield 'a full largest read' => [
            KeyedQueries::KEYS_PER_READ,
            KeyedQueries::KEYS_PER_READ,
        ];
    }

    public function test_entries_read_by_key_refuse_more_keys_than_one_read_takes(): void
    {
        $this->expectException(RuntimeException::class);

        self::queries(new SqliteDialect())->entries(
            self::querySpec(),
            range(
                1,
                KeyedQueries::KEYS_PER_READ + 1,
            ),
        );
    }

    public function test_a_read_by_key_at_its_naming_context_root_checks_only_the_context_key(): void
    {
        $query = self::queries(new SqliteDialect())->entries(
            self::querySpec(
                scope: self::subtreeOf('dc=foo,dc=bar'),
                namingContext: self::wholeContext(7),
            ),
            [3],
        );

        self::assertStringNotContainsString(
            'LIKE',
            $query->sql,
        );
        self::assertStringEndsWith(
            ' AND naming_context_id = ?',
            $query->sql,
        );
        self::assertSame(
            [7],
            array_slice(
                $query->params,
                -1,
            ),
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

    private static function queries(PdoEntryListDialectInterface $dialect): KeyedQueries
    {
        return new KeyedQueries(
            $dialect,
            new ListScopeConditions($dialect),
        );
    }
}
