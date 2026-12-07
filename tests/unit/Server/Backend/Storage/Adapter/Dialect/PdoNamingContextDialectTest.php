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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\ContextTable;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\DescendantScope;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\MysqlDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\PdoDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function str_contains;
use function substr_count;

final class PdoNamingContextDialectTest extends TestCase
{
    /**
     * @param callable(PdoDialectInterface): string $statement
     */
    #[DataProvider('restampProvider')]
    public function test_each_dialect_binds_a_restamp_with_the_same_markers(callable $statement): void
    {
        self::assertSame(
            substr_count(
                $statement(new SqliteDialect()),
                '?',
            ),
            substr_count(
                $statement(new MysqlDialect()),
                '?',
            ),
        );
    }

    /**
     * @param callable(PdoDialectInterface): string $statement
     */
    #[DataProvider('restampProvider')]
    public function test_mysql_drives_a_restamp_from_the_keys_it_picks(callable $statement): void
    {
        self::assertStringContainsString(
            'STRAIGHT_JOIN',
            $statement(new MysqlDialect()),
        );
    }

    #[DataProvider('contextTableProvider')]
    public function test_a_restamp_updates_the_table_it_is_given_by_its_key_column(ContextTable $table): void
    {
        self::assertSame(
            [true, true],
            [
                str_contains(
                    (new SqliteDialect())->queryRestampEntry($table),
                    "UPDATE {$table->value}",
                ),
                str_contains(
                    (new MysqlDialect())->queryRestampEntry($table),
                    "STRAIGHT_JOIN {$table->value} t ON t.{$table->keyColumn()} = restamp.entry_id",
                ),
            ],
        );
    }

    public function test_a_restamp_beneath_a_dn_by_parent_links_walks_them(): void
    {
        $sql = (new SqliteDialect())->queryRestampDescendants(
            ContextTable::Sidecar,
            DescendantScope::ParentLinks,
        );

        self::assertSame(
            [true, false],
            [
                str_contains(
                    $sql,
                    'WITH RECURSIVE',
                ),
                str_contains(
                    $sql,
                    'LIKE',
                ),
            ],
        );
    }

    public function test_a_restamp_beneath_a_dn_by_parent_links_checks_the_context_on_the_walked_rows(): void
    {
        self::assertSame(
            [true, true],
            [
                str_contains(
                    (new SqliteDialect())->queryRestampDescendants(
                        ContextTable::Sidecar,
                        DescendantScope::ParentLinks,
                    ),
                    'FROM subtree WHERE naming_context_id <> ?',
                ),
                str_contains(
                    (new MysqlDialect())->queryRestampDescendants(
                        ContextTable::Sidecar,
                        DescendantScope::ParentLinks,
                    ),
                    'FROM subtree WHERE naming_context_id <> ?',
                ),
            ],
        );
    }

    public function test_mysql_renames_beneath_a_dn_by_parent_links_from_the_materialized_walk(): void
    {
        $sql = (new MysqlDialect())->queryRenameDescendants(DescendantScope::ParentLinks);

        self::assertSame(
            [true, true],
            [
                str_contains(
                    $sql,
                    'NO_MERGE(renamed)',
                ),
                str_contains(
                    $sql,
                    'STRAIGHT_JOIN entries e',
                ),
            ],
        );
    }

    public function test_mysql_renames_beneath_a_dn_by_suffix_with_the_filtered_update(): void
    {
        self::assertStringNotContainsString(
            'STRAIGHT_JOIN',
            (new MysqlDialect())->queryRenameDescendants(DescendantScope::DnSuffix),
        );
    }

    /**
     * @return Generator<string, array{callable(PdoDialectInterface): string}>
     */
    public static function restampProvider(): Generator
    {
        yield 'the entries adopted beneath a parent' => [
            static fn(PdoDialectInterface $dialect): string => $dialect->queryAdoptDescendants(),
        ];
        foreach (ContextTable::cases() as $table) {
            yield "the {$table->name} rows of one entry" => [
                static fn(PdoDialectInterface $dialect): string => $dialect->queryRestampEntry($table),
            ];
            yield "the {$table->name} rows beneath a DN by parent links" => [
                static fn(PdoDialectInterface $dialect): string => $dialect->queryRestampDescendants(
                    $table,
                    DescendantScope::ParentLinks,
                ),
            ];
            yield "the {$table->name} rows beneath a DN by suffix" => [
                static fn(PdoDialectInterface $dialect): string => $dialect->queryRestampDescendants(
                    $table,
                    DescendantScope::DnSuffix,
                ),
            ];
            yield "the {$table->name} rows still in a context beneath a DN" => [
                static fn(PdoDialectInterface $dialect): string => $dialect->queryRestampContextBelow($table),
            ];
        }
        yield 'the entries renamed beneath a DN by parent links' => [
            static fn(PdoDialectInterface $dialect): string => $dialect->queryRenameDescendants(
                DescendantScope::ParentLinks,
            ),
        ];
    }

    /**
     * @return Generator<string, array{ContextTable}>
     */
    public static function contextTableProvider(): Generator
    {
        foreach (ContextTable::cases() as $table) {
            yield $table->name => [$table];
        }
    }
}
