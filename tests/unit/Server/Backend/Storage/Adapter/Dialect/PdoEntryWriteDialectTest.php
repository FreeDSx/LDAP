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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\DescendantScope;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\MysqlDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\PdoDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function str_contains;
use function substr_count;

final class PdoEntryWriteDialectTest extends TestCase
{
    /**
     * @param callable(PdoDialectInterface): string $statement
     */
    #[DataProvider('renameProvider')]
    public function test_each_dialect_binds_a_rename_with_the_same_markers(callable $statement): void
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
    #[DataProvider('renameProvider')]
    public function test_a_rename_leaves_the_naming_context_of_what_it_moves_alone(callable $statement): void
    {
        self::assertSame(
            [false, false],
            [
                str_contains(
                    $statement(new SqliteDialect()),
                    'naming_context_id',
                ),
                str_contains(
                    $statement(new MysqlDialect()),
                    'naming_context_id',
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

    public function test_each_dialect_updates_only_attributes_by_entry_id(): void
    {
        foreach ([new SqliteDialect(), new MysqlDialect()] as $dialect) {
            $sql = $dialect->queryUpdateAttributes();

            self::assertSame(
                2,
                substr_count(
                    $sql,
                    '?',
                ),
            );
            self::assertStringContainsString(
                'SET attributes = ?',
                $sql,
            );
            self::assertStringContainsString(
                'WHERE entry_id = ?',
                $sql,
            );
            self::assertStringNotContainsString(
                'naming_context_id',
                $sql,
            );
        }
    }

    /**
     * @return Generator<string, array{callable(PdoDialectInterface): string}>
     */
    public static function renameProvider(): Generator
    {
        yield 'the entry renamed in place' => [
            static fn(PdoDialectInterface $dialect): string => $dialect->queryRenameEntry(),
        ];
        foreach (DescendantScope::cases() as $scope) {
            yield "the entries renamed beneath a DN by {$scope->name}" => [
                static fn(PdoDialectInterface $dialect): string => $dialect->queryRenameDescendants($scope),
            ];
        }
    }
}
