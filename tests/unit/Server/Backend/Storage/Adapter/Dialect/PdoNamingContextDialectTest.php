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

    public function test_a_restamp_beneath_a_dn_by_parent_links_walks_them(): void
    {
        $sql = (new SqliteDialect())->querySidecarRestampDescendants(DescendantScope::ParentLinks);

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
                    (new SqliteDialect())->querySidecarRestampDescendants(DescendantScope::ParentLinks),
                    'FROM subtree WHERE naming_context_id <> ?',
                ),
                str_contains(
                    (new MysqlDialect())->querySidecarRestampDescendants(DescendantScope::ParentLinks),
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
        yield 'the sidecar of one entry' => [
            static fn(PdoDialectInterface $dialect): string => $dialect->querySidecarRestampEntry(),
        ];
        yield 'the sidecar beneath a DN by parent links' => [
            static fn(PdoDialectInterface $dialect): string => $dialect->querySidecarRestampDescendants(
                DescendantScope::ParentLinks,
            ),
        ];
        yield 'the sidecar beneath a DN by suffix' => [
            static fn(PdoDialectInterface $dialect): string => $dialect->querySidecarRestampDescendants(
                DescendantScope::DnSuffix,
            ),
        ];
        yield 'the sidecar still in a context beneath a DN' => [
            static fn(PdoDialectInterface $dialect): string => $dialect->querySidecarRestampContextBelow(),
        ];
        yield 'the entries renamed beneath a DN by parent links' => [
            static fn(PdoDialectInterface $dialect): string => $dialect->queryRenameDescendants(
                DescendantScope::ParentLinks,
            ),
        ];
    }
}
