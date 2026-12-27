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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\DescendantScope;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Pause\SqliteStatementPause;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ListQuerySpec;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ListScopeConditions;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ScopedListQuery;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\ListQueryFixtureTrait;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;

final class ScopedListQueryTest extends TestCase
{
    use ListQueryFixtureTrait;

    /**
     * @return iterable<string, array{ListQuerySpec, string}>
     */
    public static function pausedListsProvider(): iterable
    {
        $filter = new SqlFilterResult(
            'x = 1',
            [],
        );

        yield 'every entry' => [
            self::querySpec(filter: $filter),
            'FROM entries WHERE freedsx_pause() AND (x = 1)',
        ];
        yield 'the children of an entry' => [
            self::querySpec(
                self::childrenOf('dc=foo,dc=bar'),
                $filter,
            ),
            'WHERE lc_parent_dn = ? AND freedsx_pause() AND (x = 1)',
        ];
        yield 'the filtered entries below another' => [
            self::querySpec(
                self::subtreeOf('dc=foo,dc=bar'),
                $filter,
            ),
            'WHERE freedsx_pause() AND (x = 1) AND (lc_dn = ? OR lc_dn LIKE ?',
        ];
        yield 'the entries below another' => [
            self::querySpec(self::subtreeOf(
                'dc=foo,dc=bar',
                SubentryVisibility::Hide,
            )),
            'FROM subtree WHERE freedsx_pause() AND entry_id NOT IN',
        ];
    }

    #[DataProvider('pausedListsProvider')]
    public function test_the_pause_comes_before_every_condition_on_the_listed_entries(
        ListQuerySpec $spec,
        string $expected,
    ): void {
        $dialect = new SqliteDialect();
        $subject = new ScopedListQuery(
            $dialect,
            new ListScopeConditions($dialect),
            DescendantScope::ParentLinks,
            new SqliteStatementPause(new RecordingSleeper()),
        );

        self::assertStringContainsString(
            $expected,
            self::flat($subject->matchingKeys($spec)->sql),
        );
    }
}
