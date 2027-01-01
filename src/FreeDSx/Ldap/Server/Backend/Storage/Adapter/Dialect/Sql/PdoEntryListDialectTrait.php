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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql;

use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\ListColumns;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SortedQuery;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SortKeySource;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SortKeySpec;

use function implode;
use function strtolower;

/**
 * Cross-platform entry list SQL shared by every PdoEntryListDialectInterface implementation.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
trait PdoEntryListDialectTrait
{
    public function queryFetchAll(ListColumns $columns): string
    {
        $selected = $this->columnsOf(
            $columns,
            'entries',
        );

        return <<<SQL
            SELECT {$selected}
            FROM entries
        SQL;
    }

    public function queryFetchChildren(ListColumns $columns): string
    {
        $selected = $this->columnsOf(
            $columns,
            'entries',
        );

        return <<<SQL
            SELECT {$selected}
            FROM entries
            WHERE {$this->dnIs('lc_parent_dn')}
        SQL;
    }

    public function queryChildDNs(int $count): string
    {
        $beneath = $this->dnIn(
            'lc_parent_dn',
            $count,
        );

        return <<<SQL
            SELECT lc_dn
            FROM entries
            WHERE $beneath
        SQL;
    }

    public function queryEntriesAt(int $count): string
    {
        $named = $this->dnIn(
            'lc_dn',
            $count,
        );

        return <<<SQL
            SELECT entry_id, dn, attributes
            FROM entries
            WHERE $named
        SQL;
    }

    public function querySubtree(): string
    {
        // Only the key and the DN it recurses on are carried, as a stored entry would be copied at every step.
        return <<<SQL
            WITH RECURSIVE subtree AS (
                SELECT entry_id, {$this->dnKey('lc_dn')} AS dn_key
                FROM entries
                WHERE {$this->dnIs('lc_dn')}
                UNION ALL
                SELECT e.entry_id, {$this->dnKey('e.lc_dn')}
                FROM entries e
                INNER JOIN subtree s ON {$this->dnKey('e.lc_parent_dn')} = s.dn_key
            )
            SELECT entry_id FROM subtree
        SQL;
    }

    public function querySubentryCondition(
        string $dnColumn,
        bool $exclude,
    ): string {
        $operator = $exclude
            ? 'NOT IN'
            : 'IN';
        $objectClass = strtolower(AttributeTypeOid::NAME_OBJECT_CLASS);
        $subentry = strtolower(ObjectClassOid::NAME_SUBENTRY);

        return <<<SQL
            $dnColumn $operator (
                SELECT sub.owner_entry_id
                FROM entry_attribute_values sub
                WHERE sub.attr_name_lower = '$objectClass'
                  AND sub.value_lower = '$subentry'
            )
        SQL;
    }

    public function sortedKeysQuery(
        string $baseSql,
        array $baseParams,
        array $sortKeys,
    ): SortedQuery {
        $projections = [];
        $orderTerms = [];
        $sortParams = [];

        // MySQL/MariaDB lack NULLS FIRST/LAST and would re-run the correlated subquery per ORDER BY term; project the
        // key once into a derived table, then order by the materialised column (single evaluation per candidate).
        foreach ($sortKeys as $index => $sortKey) {
            $alias = '__sk' . $index;
            $least = $this->leastSortValue(
                $sortKey,
                '__base.entry_id',
            );
            $projections[] = "{$least} AS {$alias}";
            $orderTerms[] = "{$alias} IS NULL {$sortKey->direction}, {$alias} {$sortKey->direction}";
            $sortParams[] = $sortKey->attributeLower;
        }
        // A unique last term keeps tied rows in one order across the batches and pages that resume the sort.
        $orderTerms[] = 'entry_id';

        $projection = implode(",\n", $projections);
        $order = implode(', ', $orderTerms);

        // As a derived table, the base query fails on some MariaDB versions when the prepared statement runs again.
        $sql = <<<SQL
            WITH __base AS ({$baseSql})
            SELECT entry_id FROM (
                SELECT __base.entry_id,
                {$projection}
                FROM __base
            ) __keyed
            ORDER BY {$order}
            SQL;

        return new SortedQuery(
            $sql,
            array_merge(
                $baseParams,
                $sortParams,
            ),
        );
    }

    public function queryAheadCount(
        string $baseSql,
        SortKeySpec $primary,
    ): string {
        $least = $this->leastSortValue(
            $primary,
            '__base.entry_id',
        );
        $boundary = $primary->numeric
            ? $this->castToInteger('?')
            : '?';
        // RFC 2891 §2.2: a missing value orders ahead of every value in descending order; COALESCE reads the key once.
        $ahead = $primary->direction === 'ASC'
            ? "__k < {$boundary}"
            : "COALESCE(__k > {$boundary}, 1)";

        return <<<SQL
            WITH __base AS ({$baseSql})
            SELECT COUNT(*) FROM (
                SELECT {$least} AS __k
                FROM __base
            ) __keyed
            WHERE {$ahead}
            SQL;
    }

    /**
     * The columns of a stored entry a list query returns.
     */
    protected function listColumns(): string
    {
        return 'entry_id, lc_dn, dn, attributes';
    }

    /**
     * Two string expressions joined in the dialect's own spelling.
     */
    abstract protected function concat(
        string $left,
        string $right,
    ): string;

    /**
     * An expression cast to an integer in the dialect's own spelling.
     */
    abstract protected function castToInteger(string $expression): string;

    /**
     * The selected columns, with any child flag correlated against the row being returned.
     */
    private function columnsOf(
        ListColumns $columns,
        string $outerTable,
    ): string {
        return match ($columns) {
            ListColumns::Keys => 'entry_id',
            ListColumns::Names => 'entry_id, lc_dn, dn',
            ListColumns::Entries => $this->listColumns(),
            ListColumns::EntriesWithChildFlag => $this->listColumns() . <<<SQL
                , EXISTS (
                    SELECT 1
                    FROM entries child
                    WHERE {$this->dnKey('child.lc_parent_dn')} = {$this->dnKey("$outerTable.lc_dn")}) AS has_children
                SQL,
        };
    }

    /**
     * The least of the values a sort key orders an entry by (RFC 2891 §2), correlated on the entry's key.
     */
    private function leastSortValue(
        SortKeySpec $sortKey,
        string $entryId,
    ): string {
        $value = $sortKey->numeric
            ? $this->castToInteger('eav.value_lower')
            : 'eav.value_lower';

        // Each linked DN is read in a nested select to keep a joined entries table from hiding the correlated entry_id.
        $linkedDn = '(SELECT t.lc_dn FROM entries t WHERE t.entry_id = l.target_entry_id)';

        // Followed by the uid, the DN gives the same key the value index holds for the value.
        $linkedKey = $sortKey->source === SortKeySource::LinksWithUid
            ? $this->concat(
                $linkedDn,
                'l.target_uid',
            )
            : $linkedDn;

        return match ($sortKey->source) {
            SortKeySource::Values => <<<SQL
                (SELECT MIN({$value})
                 FROM entry_attribute_values eav
                 WHERE eav.owner_entry_id = {$entryId}
                   AND eav.attr_name_lower = ?)
                SQL,
            SortKeySource::Links,
            SortKeySource::LinksWithUid => <<<SQL
                (SELECT MIN({$linkedKey})
                 FROM entry_attribute_links l
                 WHERE l.owner_entry_id = {$entryId}
                   AND l.attr_name_lower = ?)
                SQL,
            SortKeySource::Backlinks => <<<SQL
                (SELECT MIN((SELECT o.lc_dn FROM entries o WHERE o.entry_id = l.owner_entry_id))
                 FROM entry_attribute_links l
                 WHERE l.target_entry_id = {$entryId}
                   AND l.attr_name_lower = ?
                   AND l.backlinked = 1)
                SQL,
        };
    }
}
