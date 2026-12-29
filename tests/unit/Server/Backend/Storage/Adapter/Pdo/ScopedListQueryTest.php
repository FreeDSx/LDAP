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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\ListColumns;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ListQuerySpec;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ListScopeConditions;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ScopedListQuery;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterShape;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\ListQueryFixtureTrait;

final class ScopedListQueryTest extends TestCase
{
    use ListQueryFixtureTrait;

    /**
     * @return iterable<string, array{ListQuerySpec, bool}>
     */
    public static function listsProvider(): iterable
    {
        $readsLinks = new SqlFilterResult(
            'entry_id IN (SELECT 1)',
            [],
            shape: FilterShape::uncounted(),
        );
        $checksEach = new SqlFilterResult(
            'entry_id IN (SELECT 1)',
            [],
            shape: FilterShape::uncounted(),
            correlatedSql: 'EXISTS (SELECT 1)',
        );

        yield 'every entry' => [
            self::querySpec(),
            false,
        ];
        yield 'every entry by a set of links' => [
            self::querySpec(filter: $readsLinks),
            true,
        ];
        yield 'the entries below another by a set of links' => [
            self::querySpec(
                self::subtreeOf('dc=foo,dc=bar'),
                $readsLinks,
            ),
            true,
        ];
        yield 'the children of an entry by a set of links' => [
            self::querySpec(
                self::childrenOf('dc=foo,dc=bar'),
                $readsLinks,
            ),
            true,
        ];
        yield 'the children of an entry by a check on each' => [
            self::querySpec(
                self::childrenOf('dc=foo,dc=bar'),
                $checksEach,
            ),
            false,
        ];
    }

    #[DataProvider('listsProvider')]
    public function test_a_list_is_long_when_its_filter_reads_a_whole_set(
        ListQuerySpec $spec,
        bool $isLong,
    ): void {
        $dialect = new SqliteDialect();
        $subject = new ScopedListQuery(
            $dialect,
            new ListScopeConditions($dialect),
        );

        self::assertSame(
            $isLong,
            $subject->build(
                $spec,
                ListColumns::Keys,
            )->isLong,
        );
    }
}
