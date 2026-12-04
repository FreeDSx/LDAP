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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoEntryListDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\DescendantScope;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\ListColumns;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SortKeySpec;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterUtility;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;

use function array_merge;
use function array_pad;
use function count;
use function implode;
use function sprintf;

/**
 * Builds the SQL query for EntryLister::list().
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class PdoListQueryBuilder
{
    /**
     * Keys one read by key takes, well inside the placeholder limits of every supported driver.
     */
    public const KEYS_PER_READ = 512;

    /**
     * Key counts a read by key is padded to, keeping every read to a few prepared statements.
     */
    private const KEY_READ_SIZES = [
        8,
        64,
        self::KEYS_PER_READ,
    ];

    public function __construct(
        private PdoEntryListDialectInterface $dialect,
        private DescendantScope $subtreeScope = DescendantScope::ParentLinks,
    ) {}

    /**
     * @param list<string> $parents canonical DNs of the entries whose children are read
     */
    public function buildChildDns(array $parents): SqlQuery
    {
        return new SqlQuery(
            $this->dialect->queryChildDns(count($parents)),
            $parents,
        );
    }

    /**
     * @param list<string> $dns canonical DNs of the entries read
     */
    public function buildEntriesAt(array $dns): SqlQuery
    {
        return new SqlQuery(
            $this->dialect->queryEntriesAt(count($dns)),
            $dns,
        );
    }

    /**
     * An unsorted list in key order, resumed by seeking past the last key read.
     *
     * @throws RuntimeException when the list is sorted.
     */
    public function build(ListQuerySpec $spec): SqlQuery
    {
        if ($spec->sortKeys !== []) {
            throw new RuntimeException('A sorted list is read by its sorted keys.');
        }
        $streamed = $this->tryBuildStreamingQuery($spec);

        if ($streamed !== null) {
            return $streamed;
        }
        $query = $this->baseQuery(
            $spec,
            $spec->entryColumns(),
        )->appending(' ORDER BY entry_id');

        // Bound rather than inlined: an inlined limit makes every distinct client size limit its own prepared statement.
        return $spec->limit === null
            ? $query
            : $query->appending(
                ' LIMIT ?',
                [$spec->limit],
            );
    }

    /**
     * The keys of a sorted list from a position in it, sorting no stored attributes along with them.
     */
    public function buildSortedKeys(
        ListQuerySpec $spec,
        int $offset,
        int $count,
    ): SqlQuery {
        return $this->applySort(
            $this->baseQuery(
                $spec,
                ListColumns::Keys,
            ),
            $spec->sortKeys,
        )->appending(
            ' LIMIT ? OFFSET ?',
            [
                $count,
                $offset,
            ],
        );
    }

    /**
     * The listed entries among the keys, scoped and filtered again since an entry can change once its key is read.
     *
     * @param non-empty-list<int> $keys
     * @throws RuntimeException when given more keys than one read takes.
     */
    public function buildEntriesByKey(
        ListQuerySpec $spec,
        array $keys,
    ): SqlQuery {
        $padded = self::padded($keys);
        $query = new SqlQuery(
            $this->dialect->queryFetchAll($spec->entryColumns())
                . ' WHERE entry_id IN (' . SqlFilterUtility::markers(count($padded)) . ')',
            $padded,
        );
        $scope = $this->scopeCondition($spec);

        if ($scope !== null) {
            $query = $query->appending(
                ' AND ' . $scope->sql,
                $scope->params,
            );
        }

        // Only an exact filter is checked here, as any other is checked again on each entry read.
        if ($spec->filter?->isExact === true) {
            $query = $query->appending(
                ' AND (' . ($spec->filter->correlatedSql ?? $spec->filter->sql) . ')',
                $spec->filter->params,
            );
        }
        $subentryCondition = $this->subentryCondition(
            $spec->scope->subentries,
            'entry_id',
        );

        return $subentryCondition === null
            ? $query
            : $query->appending(' AND ' . $subentryCondition);
    }

    /**
     * The rows the list query yields, scoped and filtered but unordered, counting no further than the spec's limit.
     */
    public function buildCount(ListQuerySpec $spec): SqlQuery
    {
        $base = $this->baseQuery(
            $spec,
            ListColumns::Keys,
        );
        // A bounded count carries only the key past the filter and never copies the stored attributes.
        $query = new SqlQuery(
            "SELECT scoped.entry_id FROM ($base->sql) scoped",
            $base->params,
        );

        if ($spec->limit !== null) {
            $query = $query->appending(
                ' LIMIT ?',
                [$spec->limit],
            );
        }

        return new SqlQuery(
            "SELECT COUNT(*) FROM ($query->sql) listed",
            $query->params,
        );
    }

    /**
     * The rows the list query yields ahead of a boundary on its primary sort key, keyed as the sort keys them.
     */
    public function buildAheadCount(
        ListQuerySpec $spec,
        SortBoundary $boundary,
    ): SqlQuery {
        $base = $this->baseQuery(
            $spec,
            ListColumns::Keys,
        );

        return new SqlQuery(
            $this->dialect->queryAheadCount(
                $base->sql,
                $boundary->key,
            ),
            [
                $boundary->key->attributeLower,
                ...$base->params,
                $boundary->value,
            ],
        );
    }

    /**
     * Bounds work to the spec's limit by pushing DISTINCT + subtree scope + LIMIT into the sidecar sub-select, wrapped
     * in a derived table (portable: MySQL/MariaDB reject LIMIT directly inside IN, and it still streams on SQLite).
     *
     * @param list<string> $filterParams
     */
    public function buildStreamingQuery(
        string $sidecarCondition,
        array $filterParams,
        ListQuerySpec $spec,
    ): SqlQuery {
        $fetchAll = $this->dialect->queryFetchAll($spec->entryColumns());
        $params = $filterParams;
        $base = $spec->base();
        $after = $spec->after;

        // This shape exists to bound the candidate scan, so it is only ever built with a bound to spend.
        $limit = $spec->limit ?? throw new RuntimeException(
            'A streaming list query requires a row bound.',
        );

        // Applied inside the candidate select, since the limit below it would otherwise be spent on excluded rows.
        $subentryCondition = $this->subentryCondition(
            $spec->scope->subentries,
            's.owner_entry_id',
        );
        $subentryClause = $subentryCondition !== null
            ? "AND $subentryCondition"
            : '';

        // Seeks and orders inside the candidate select as well, so the limit is spent on rows the caller has not seen.
        $seekClause = $after !== null
            ? 'AND s.owner_entry_id > ?'
            : '';

        if ($base === '') {
            $inner = <<<SQL
                SELECT DISTINCT s.owner_entry_id AS d FROM entry_attribute_values s
                    WHERE $sidecarCondition
                    $subentryClause
                    $seekClause
                    ORDER BY s.owner_entry_id
                    LIMIT ?
                SQL;
        } else {
            // Scope reads off entries, since the sidecar holds the key rather than the DN. The join is on the
            // entry key, so the limit still bounds the candidate scan.
            $inner = <<<SQL
                SELECT DISTINCT s.owner_entry_id AS d FROM entry_attribute_values s
                    INNER JOIN entries scope ON scope.entry_id = s.owner_entry_id
                    WHERE $sidecarCondition
                      AND (scope.lc_dn = ? OR scope.lc_dn LIKE ? ESCAPE '!')
                    $subentryClause
                    $seekClause
                    ORDER BY s.owner_entry_id
                    LIMIT ?
                SQL;
            $params[] = $base;
            $params[] = DescendantScope::DnSuffix->bindingFor($base);
        }

        if ($after !== null) {
            $params[] = $after->position;
        }

        $params[] = $limit;

        return new SqlQuery(
            "$fetchAll WHERE entry_id IN (SELECT t.d FROM ($inner) t) ORDER BY entry_id",
            $params,
        );
    }

    /**
     * The scoped and filtered rows, before any order or bound.
     */
    private function baseQuery(
        ListQuerySpec $spec,
        ListColumns $columns,
    ): SqlQuery {
        $base = $spec->base();
        $subentryCondition = $this->subentryCondition(
            $spec->scope->subentries,
            'entry_id',
        );
        // Only a root-spanning list carries reserved contexts to skip; other scopes get an empty, no-op clause.
        $excluded = $this->excludedSuffixClause($spec->scope->excludedSuffixes);
        // An unsorted list resumes past the last key read, while a sorted one resumes by its position in the sort.
        $seek = $spec->after !== null && $spec->sortKeys === []
            ? new SqlQuery(
                'entry_id > ?',
                [$spec->after->position],
            )
            : null;

        return match (true) {
            !$spec->scope->subtree => $this->buildChildQuery(
                $base,
                $spec->filter,
                $subentryCondition,
                $excluded,
                $seek,
                $columns,
            ),
            $base === '' => $this->buildRootQuery(
                $spec->filter,
                $subentryCondition,
                $excluded,
                $seek,
                $columns,
            ),
            default => $this->buildSubtreeQuery(
                $base,
                $spec->filter,
                $subentryCondition,
                $seek,
                $columns,
            ),
        };
    }

    /**
     * The streaming fast path, or null when it does not apply.
     *
     * A single drivable sidecar leaf under a bounded, unsorted subtree/root search drives off the sidecar index so the
     * limit short-circuits candidate scanning.
     */
    private function tryBuildStreamingQuery(ListQuerySpec $spec): ?SqlQuery
    {
        if (!$spec->scope->subtree || $spec->limit === null) {
            return null;
        }

        // A reserved context to skip only arises at the root; fall back so the exclusion lands in one scope branch.
        if ($spec->scope->excludedSuffixes !== []) {
            return null;
        }

        if ($spec->filter === null || $spec->filter->sidecarCondition === null) {
            return null;
        }

        return $this->buildStreamingQuery(
            $spec->filter->sidecarCondition,
            $spec->filter->params,
            $spec,
        );
    }

    private function buildChildQuery(
        string $base,
        ?SqlFilterResult $filterResult,
        ?string $subentryCondition,
        SqlQuery $excluded,
        ?SqlQuery $seek,
        ListColumns $columns,
    ): SqlQuery {
        $query = new SqlQuery(
            $this->dialect->queryFetchChildren($columns),
            [$base],
        );

        if ($filterResult !== null) {
            // short-circuits the child scan instead of an IN list materialising the whole match set (O(directory)).
            $filterSql = $filterResult->correlatedSql ?? $filterResult->sql;
            $query = $query->appending(
                ' AND (' . $filterSql . ')',
                $filterResult->params,
            );
        }

        if ($subentryCondition !== null) {
            $query = $query->appending(' AND ' . $subentryCondition);
        }

        if ($excluded->sql !== '') {
            $query = $query->appending(
                ' AND ' . $excluded->sql,
                $excluded->params,
            );
        }

        return $this->appendSeek(
            $query,
            $seek,
            true,
        );
    }

    private function buildRootQuery(
        ?SqlFilterResult $filterResult,
        ?string $subentryCondition,
        SqlQuery $excluded,
        ?SqlQuery $seek,
        ListColumns $columns,
    ): SqlQuery {
        $conditions = [];
        $params = [];

        if ($filterResult !== null) {
            $conditions[] = '(' . $filterResult->sql . ')';
            $params = $filterResult->params;
        }

        if ($subentryCondition !== null) {
            $conditions[] = $subentryCondition;
        }

        if ($excluded->sql !== '') {
            $conditions[] = $excluded->sql;
            $params = array_merge(
                $params,
                $excluded->params,
            );
        }

        if ($seek !== null) {
            $conditions[] = $seek->sql;
            $params = array_merge(
                $params,
                $seek->params,
            );
        }

        if ($conditions === []) {
            return new SqlQuery($this->dialect->queryFetchAll($columns));
        }

        return new SqlQuery(
            $this->dialect->queryFetchAll($columns) . ' WHERE ' . implode(
                ' AND ',
                $conditions,
            ),
            $params,
        );
    }

    private function buildSubtreeQuery(
        string $base,
        ?SqlFilterResult $filterResult,
        ?string $subentryCondition,
        ?SqlQuery $seek,
        ListColumns $columns,
    ): SqlQuery {
        if ($filterResult === null && $this->subtreeScope === DescendantScope::ParentLinks) {
            $query = new SqlQuery(
                $this->dialect->querySubtree($columns),
                [$base],
            );
            $hasWhere = $subentryCondition !== null;

            if ($subentryCondition !== null) {
                $query = $query->appending(' WHERE ' . $subentryCondition);
            }

            return $this->appendSeek(
                $query,
                $seek,
                $hasWhere,
            );
        }

        return $this->buildSuffixScopedQuery(
            $base,
            $filterResult,
            $subentryCondition,
            $seek,
            $columns,
        );
    }

    /**
     * Scope is a DN suffix match, LIKE-checked per candidate when a filter drives via the sidecar index.
     */
    private function buildSuffixScopedQuery(
        string $base,
        ?SqlFilterResult $filterResult,
        ?string $subentryCondition,
        ?SqlQuery $seek,
        ListColumns $columns,
    ): SqlQuery {
        $fetchAll = $this->dialect->queryFetchAll($columns);
        $filterClause = $filterResult !== null
            ? "($filterResult->sql) AND"
            : '';
        $subentryClause = $subentryCondition !== null
            ? "AND $subentryCondition"
            : '';
        $sql = <<<SQL
            $fetchAll WHERE $filterClause
            (lc_dn = ? OR lc_dn LIKE ? ESCAPE '!')
            $subentryClause
            SQL;

        $params = $filterResult->params ?? [];
        $params[] = $base;
        $params[] = DescendantScope::DnSuffix->bindingFor($base);

        return $this->appendSeek(
            new SqlQuery(
                $sql,
                $params,
            ),
            $seek,
            true,
        );
    }

    /**
     * Appended last so its bindings follow every condition already in the query.
     */
    private function appendSeek(
        SqlQuery $query,
        ?SqlQuery $seek,
        bool $hasWhere,
    ): SqlQuery {
        if ($seek === null) {
            return $query;
        }

        return $query->appending(
            ($hasWhere ? ' AND ' : ' WHERE ') . $seek->sql,
            $seek->params,
        );
    }

    /**
     * The dialect condition for the given visibility, or null when both populations are selected.
     */
    private function subentryCondition(
        SubentryVisibility $subentries,
        string $dnColumn,
    ): ?string {
        return match ($subentries) {
            SubentryVisibility::All => null,
            SubentryVisibility::Hide => $this->dialect->querySubentryCondition($dnColumn, true),
            SubentryVisibility::Only => $this->dialect->querySubentryCondition($dnColumn, false),
        };
    }

    /**
     * A conjunction keeping each reserved context's subtree out of the list, or an empty query when none apply.
     *
     * @param list<Dn> $excludedSuffixes
     */
    private function excludedSuffixClause(array $excludedSuffixes): SqlQuery
    {
        $conditions = [];
        $params = [];
        foreach ($excludedSuffixes as $suffix) {
            $normalized = $suffix->normalizedString();
            $conditions[] = "lc_dn <> ? AND lc_dn NOT LIKE ? ESCAPE '!'";
            $params[] = $normalized;
            $params[] = DescendantScope::DnSuffix->bindingFor($normalized);
        }

        return new SqlQuery(
            implode(' AND ', $conditions),
            $params,
        );
    }

    /**
     * The scope checked on each row, as a read by key has no tree to walk.
     */
    private function scopeCondition(ListQuerySpec $spec): ?SqlQuery
    {
        $base = $spec->base();

        if (!$spec->scope->subtree) {
            return new SqlQuery(
                'lc_parent_dn = ?',
                [$base],
            );
        }
        if ($base === '') {
            return null;
        }

        return new SqlQuery(
            "(lc_dn = ? OR lc_dn LIKE ? ESCAPE '!')",
            [
                $base,
                DescendantScope::DnSuffix->bindingFor($base),
            ],
        );
    }

    /**
     * @param list<SortKeySpec> $sortKeys
     */
    private function applySort(
        SqlQuery $query,
        array $sortKeys,
    ): SqlQuery {
        $sorted = $this->dialect->sortedKeysQuery(
            $query->sql,
            $query->params,
            $sortKeys,
        );

        return new SqlQuery(
            $sorted->sql,
            $sorted->params,
        );
    }

    /**
     * The keys repeated up to the next read size, since a repeated key reads nothing more.
     *
     * @param non-empty-list<int> $keys
     * @return non-empty-list<int>
     * @throws RuntimeException when given more keys than one read takes.
     */
    private static function padded(array $keys): array
    {
        foreach (self::KEY_READ_SIZES as $size) {
            if (count($keys) <= $size) {
                return array_pad(
                    $keys,
                    $size,
                    $keys[0],
                );
            }
        }

        throw new RuntimeException(sprintf(
            'One read by key takes at most %d keys.',
            self::KEYS_PER_READ,
        ));
    }
}
