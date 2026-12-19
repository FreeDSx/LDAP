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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\ListColumns;

/**
 * Selects a window of sorted keys without sorting the stored attributes.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SortedListQuery
{
    public function __construct(
        private PdoEntryListDialectInterface $dialect,
        private ScopedListQuery $scoped,
    ) {}

    public function keys(
        ListQuerySpec $spec,
        int $offset,
        int $count,
    ): SqlQuery {
        $base = $this->scoped->build(
            $spec,
            ListColumns::Keys,
        );
        $sorted = $this->dialect->sortedKeysQuery(
            $base->sql,
            $base->params,
            $spec->sortKeys,
        );

        return new SqlQuery(
            $sorted->sql . ' LIMIT ? OFFSET ?',
            [
                ...$sorted->params,
                $count,
                $offset,
            ],
        );
    }
}
