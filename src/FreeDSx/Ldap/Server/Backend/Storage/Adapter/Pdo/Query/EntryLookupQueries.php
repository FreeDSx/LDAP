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

use function count;

/**
 * Reads child DNs and entries at known DNs in batches.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class EntryLookupQueries
{
    public function __construct(
        private PdoEntryListDialectInterface $dialect,
    ) {}

    /**
     * @param list<string> $parents canonical DNs of the entries whose children are read
     */
    public function childDns(array $parents): SqlQuery
    {
        return new SqlQuery(
            $this->dialect->queryChildDns(count($parents)),
            $parents,
        );
    }

    /**
     * @param list<string> $dns canonical DNs of the entries read
     */
    public function entriesAt(array $dns): SqlQuery
    {
        return new SqlQuery(
            $this->dialect->queryEntriesAt(count($dns)),
            $dns,
        );
    }
}
