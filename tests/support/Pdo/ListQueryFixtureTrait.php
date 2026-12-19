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

namespace Tests\Support\FreeDSx\Ldap\Pdo;

use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SortKeySpec;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\NamingContext\NamingContextScope;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ListQuerySpec;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;

use function preg_replace;
use function strtolower;
use function trim;

/**
 * Builds list requests and their filters for the SQL assertions.
 */
trait ListQueryFixtureTrait
{
    private static function querySpec(
        ListScope $scope = new ListScope(
            new Dn(''),
            subtree: true,
        ),
        ?SqlFilterResult $filter = null,
        ?int $limit = null,
        ?NamingContextScope $namingContext = null,
    ): ListQuerySpec {
        return new ListQuerySpec(
            scope: $scope,
            filter: $filter,
            limit: $limit,
            namingContext: $namingContext,
        );
    }

    private static function subtreeOf(
        string $base = '',
        SubentryVisibility $subentries = SubentryVisibility::All,
    ): ListScope {
        return new ListScope(
            new Dn($base),
            subtree: true,
            subentries: $subentries,
        );
    }

    private static function childrenOf(
        string $base = '',
        SubentryVisibility $subentries = SubentryVisibility::All,
    ): ListScope {
        return new ListScope(
            new Dn($base),
            subtree: false,
            subentries: $subentries,
        );
    }

    private static function wholeContext(int $key): NamingContextScope
    {
        return new NamingContextScope(
            $key,
            wholeContext: true,
        );
    }

    private static function partialContext(int $key): NamingContextScope
    {
        return new NamingContextScope(
            $key,
            wholeContext: false,
        );
    }

    private function sidecarLeaf(): SqlFilterResult
    {
        return new SqlFilterResult(
            <<<SQL
                entry_id IN (
                    SELECT s.owner_entry_id
                    FROM entry_attribute_values s
                    WHERE s.attr_name_lower = 'cn'
                      AND s.value_lower = ?
                )
            SQL,
            ['smith'],
            sidecarCondition: "s.attr_name_lower = 'cn' AND s.value_lower = ?",
        );
    }

    private static function spec(
        SortKey $sortKey,
        bool $numeric = false,
    ): SortKeySpec {
        return new SortKeySpec(
            strtolower($sortKey->getAttribute()),
            $sortKey->getUseReverseOrder()
                ? 'DESC'
                : 'ASC',
            $numeric,
        );
    }

    /**
     * @return non-empty-string
     */
    private static function flat(string $sql): string
    {
        $flat = trim(preg_replace(
            '/\s+/',
            ' ',
            $sql,
        ) ?? '');

        if ($flat === '') {
            self::fail('Expected non-empty SQL.');
        }

        return $flat;
    }
}
