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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoEntryListDialectInterface;

/**
 * Counts the listed keys or those ahead of a sort boundary.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ListCountQueries
{
    public function __construct(
        private PdoEntryListDialectInterface $dialect,
        private ScopedListQuery $scoped,
    ) {}

    /**
     * The rows the list query yields, scoped and filtered but unordered, counting no further than the spec's limit.
     */
    public function listed(ListQuerySpec $spec): SqlQuery
    {
        $query = $this->scoped->matchingKeys($spec);

        if ($spec->limit !== null) {
            $query = $query->appending(
                ' LIMIT ?',
                [$spec->limit],
            );
        }

        return new SqlQuery(
            "SELECT COUNT(*) FROM ($query->sql) listed",
            $query->params,
            isLong: true,
        );
    }

    /**
     * The rows the list query yields ahead of a boundary on its primary sort key, keyed as the sort keys them.
     */
    public function ahead(
        ListQuerySpec $spec,
        SortBoundary $boundary,
    ): SqlQuery {
        $base = $this->scoped->matchingKeys($spec);

        return new SqlQuery(
            $this->dialect->queryAheadCount(
                $base->sql,
                $boundary->key,
            ),
            [
                ...$base->params,
                $boundary->key->attributeLower,
                $boundary->value,
            ],
            isLong: true,
        );
    }
}
