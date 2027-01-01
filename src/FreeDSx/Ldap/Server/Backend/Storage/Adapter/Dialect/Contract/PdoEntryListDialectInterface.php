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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\ListColumns;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SortedQuery;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SortKeySpec;

/**
 * Database-specific SQL for listing entries by scope.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface PdoEntryListDialectInterface extends PdoDnKeyDialectInterface
{
    /**
     * Every entry. No parameters.
     */
    public function queryFetchAll(ListColumns $columns): string;

    /**
     * The entries directly below a parent. Parameters: [lc_parent_dn]
     */
    public function queryFetchChildren(ListColumns $columns): string;

    /**
     * Whether a one-level list should limit the matching keys before fetching the entries.
     */
    public function limitsChildKeysFirst(int $limit): bool;

    /**
     * The keys of the base entry and the descendants its stored parent links reach. Parameters: [lc_dn]
     */
    public function querySubtree(): string;

    /**
     * The lc_dn of every entry directly below any of $count parents.
     *
     * Parameters: the parents' lc_dn values
     */
    public function queryChildDNs(int $count): string;

    /**
     * The stored rows of $count entries.
     *
     * Parameters: the entries' lc_dn values
     */
    public function queryEntriesAt(int $count): string;

    /**
     * The sidecar under the alias `s`, held to its value index, led by the naming context when the read is scoped to one.
     */
    public function sidecarByValue(bool $inNamingContext): string;

    /**
     * A join keyword that keeps the table before it as the outer loop.
     */
    public function joinInOrder(): string;

    /**
     * A hint, ending in a space, that keeps a correlated subquery checked per outer row, or an empty string.
     */
    public function perRowSubqueryHint(): string;

    /**
     * Whether each statement reads an `IN (subquery)` set whole rather than checking it per row in key order.
     */
    public function readsSubqueriesWhole(): bool;

    /**
     * Whether a filtered list at a naming context's root is scoped by the context's key alone, without its DN suffix.
     */
    public function filtersWholeContextByKey(): bool;

    /**
     * A parameterless condition restricting $dnColumn to entries that lack, or carry, the subentry object class.
     */
    public function querySubentryCondition(
        string $dnColumn,
        bool $exclude,
    ): string;

    /**
     * The keys of a base query selecting keys alone, ordered by the sort keys with missing values per RFC 2891 §2.2.
     *
     * @param list<string|int> $baseParams
     * @param list<SortKeySpec> $sortKeys
     */
    public function sortedKeysQuery(
        string $baseSql,
        array $baseParams,
        array $sortKeys,
    ): SortedQuery;

    /**
     * The count of base rows whose primary sort key orders ahead of a boundary, read through the sort's own key.
     *
     * Parameters: the base query's, then the key's attribute, then the boundary
     */
    public function queryAheadCount(
        string $baseSql,
        SortKeySpec $primary,
    ): string;
}
