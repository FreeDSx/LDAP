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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\LeafRows;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SidecarLeaf;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterUtility;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;

use function array_merge;
use function array_pad;
use function array_push;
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
     * The most values a leaf may hold and still read each on its own.
     */
    public const MAX_SEEKS = 8;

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
     * @throws RuntimeException when the list is sorted or walks parent links.
     */
    public function build(ListQuerySpec $spec): SqlQuery
    {
        if ($spec->sortKeys !== []) {
            throw new RuntimeException('A sorted list is read by its sorted keys.');
        }

        return $this->tryBuildChildBatch($spec)
            ?? $this->tryBuildStreamingQuery($spec)
            ?? $this->buildOrderedList($spec);
    }

    /**
     * Whether the list is a subtree found by walking stored parent links, which yields keys alone.
     */
    public function walksParentLinks(ListQuerySpec $spec): bool
    {
        return $spec->scope->subtree
            && $spec->filter === null
            && $spec->base() !== ''
            && !$this->scopesByKeyAlone($spec)
            && $this->subtreeScope === DescendantScope::ParentLinks;
    }

    /**
     * The keys of an unsorted list in key order past the spec's cursor, no more than the count.
     *
     * @throws RuntimeException when the list is sorted.
     */
    public function buildKeys(
        ListQuerySpec $spec,
        int $count,
    ): SqlQuery {
        if ($spec->sortKeys !== []) {
            throw new RuntimeException('A sorted list is read by its sorted keys.');
        }

        return $this->baseQuery(
            $spec,
            ListColumns::Keys,
        )->appending(
            ' ORDER BY entry_id LIMIT ?',
            [$count],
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
     * Bounds work to the spec's limit by reading each seek's candidates in key order up to it, wrapped in a derived
     * table (portable: MySQL/MariaDB reject LIMIT directly inside IN, and it still streams on SQLite).
     *
     * @param non-empty-list<SidecarLeaf> $seeks
     */
    public function buildStreamingQuery(
        array $seeks,
        ListQuerySpec $spec,
    ): SqlQuery {
        // This shape exists to bound the candidate scan, so it is only ever built with a bound to spend.
        $limit = $spec->limit ?? throw new RuntimeException(
            'A streaming list query requires a row bound.',
        );
        $candidates = count($seeks) === 1
            ? $this->candidatesOf(
                $seeks[0],
                $spec,
                $limit,
            )
            : $this->mergedCandidates(
                $seeks,
                $spec,
                $limit,
            );
        $fetchAll = $this->dialect->queryFetchAll($spec->entryColumns());

        return new SqlQuery(
            "$fetchAll WHERE entry_id IN (SELECT t.d FROM ($candidates->sql) t) ORDER BY entry_id",
            $candidates->params,
        );
    }

    /**
     * Whether the filter's values are few enough for each to be read in key order on its own.
     *
     * @phpstan-assert-if-true non-empty-list<SidecarLeaf> $filter->sidecarSeeks
     */
    public function seeksEach(SqlFilterResult $filter): bool
    {
        // MySQL otherwise probes each arm of a mixed-attribute OR for every entry in scope.
        return $filter->sidecarSeeks !== []
            && count($filter->sidecarSeeks) <= self::MAX_SEEKS
            && ($filter->sidecarCondition !== null || !$this->readsSubqueriesWhole());
    }

    /**
     * Whether the dialect reads each `IN (subquery)` set whole on every statement rather than checking it per row.
     */
    public function readsSubqueriesWhole(): bool
    {
        return $this->dialect->readsSubqueriesWhole();
    }

    /**
     * A sidecar leaf checked against each listed entry in turn.
     */
    public function perRowCheck(SidecarLeaf $leaf): SqlQuery
    {
        return new SqlQuery(
            SqlFilterResult::correlatedLeaf(
                $leaf->condition,
                $this->dialect->perRowSubqueryHint(),
            ),
            $leaf->params,
        );
    }

    /**
     * The listed entries in key order, each passing a per-row check, up to a boundary key when given.
     */
    public function buildEntryWalk(
        SqlQuery $check,
        ListQuerySpec $spec,
        ?int $boundary,
    ): SqlQuery {
        $limit = $spec->limit ?? throw new RuntimeException(
            'A walk over the entries requires a row bound.',
        );
        $conditions = ['(' . $check->sql . ')'];
        $params = $check->params;
        $scope = $this->scopeCondition($spec);

        if ($scope !== null) {
            $conditions[] = $scope->sql;
            array_push(
                $params,
                ...$scope->params,
            );
        }
        $excluded = $this->excludedSuffixClause(
            $spec->scope->excludedSuffixes,
            'lc_dn',
        );

        if ($excluded->sql !== '') {
            $conditions[] = $excluded->sql;
            array_push(
                $params,
                ...$excluded->params,
            );
        }
        $subentryCondition = $this->subentryCondition(
            $spec->scope->subentries,
            'entry_id',
        );

        if ($subentryCondition !== null) {
            $conditions[] = $subentryCondition;
        }
        $query = new SqlQuery(
            $this->dialect->queryFetchAll($spec->entryColumns()) . ' WHERE ' . implode(
                ' AND ',
                $conditions,
            ),
            $params,
        );

        if ($spec->after !== null) {
            $query = $query->appending(
                ' AND entry_id > ?',
                [$spec->after->position],
            );
        }

        if ($boundary !== null) {
            $query = $query->appending(
                ' AND entry_id <= ?',
                [$boundary],
            );
        }

        return $query->appending(
            ' ORDER BY entry_id LIMIT ?',
            [$limit],
        );
    }

    /**
     * The key the given number of entries past a cursor, or none when fewer entries follow it.
     */
    public function buildWalkBoundary(
        ?PageCursor $after,
        int $steps,
    ): SqlQuery {
        $query = new SqlQuery('SELECT entry_id FROM entries');

        if ($after !== null) {
            $query = $query->appending(
                ' WHERE entry_id > ?',
                [$after->position],
            );
        }

        return $query->appending(
            ' ORDER BY entry_id LIMIT 1 OFFSET ?',
            [$steps - 1],
        );
    }

    /**
     * The highest key held, the most entries a walk could pass over.
     */
    public function buildLastKey(): SqlQuery
    {
        return new SqlQuery('SELECT MAX(entry_id) FROM entries');
    }

    /**
     * The rows a leaf matches, counted no further than the cap.
     */
    public function buildLeafCount(
        LeafRows $rows,
        int $cap,
    ): SqlQuery {
        return new SqlQuery(
            "SELECT COUNT(*) FROM ($rows->select LIMIT ?) probe",
            [
                ...$rows->params,
                $cap,
            ],
        );
    }

    /**
     * One seek's candidates in key order, as many as the limit, scoped and with subentries left out as asked.
     */
    private function candidatesOf(
        SidecarLeaf $seek,
        ListQuerySpec $spec,
        int $limit,
    ): SqlQuery {
        // Read within the context first, for the scan to seek its matches rather than every context's.
        $namingContext = $this->namingContextClause(
            $spec->namingContextId(),
            's.naming_context_id',
        );
        $namingContextClause = $namingContext->sql === ''
            ? ''
            : "AND $namingContext->sql";
        $source = $this->dialect->sidecarByValue($namingContext->sql !== '');
        $scope = $this->candidateScope($spec);

        // The scope is checked through each candidate's entry, as the sidecar holds no DN.
        $scopeJoin = $scope->sql === ''
            ? ''
            : $this->dialect->joinInOrder() . ' entries scope ON scope.entry_id = s.owner_entry_id';
        $scopeClause = $scope->sql === ''
            ? ''
            : "AND $scope->sql";

        // Applied inside the candidate select, since the limit below it would otherwise be spent on excluded rows.
        $subentryCondition = $this->subentryCondition(
            $spec->scope->subentries,
            's.owner_entry_id',
        );
        $subentryClause = $subentryCondition !== null
            ? "AND $subentryCondition"
            : '';

        // Seeks and orders inside the candidate select as well, so the limit is spent on rows the caller has not seen.
        $seekClause = $spec->after !== null
            ? 'AND s.owner_entry_id > ?'
            : '';
        $params = [
            ...$seek->params,
            ...$namingContext->params,
            ...$scope->params,
        ];

        if ($spec->after !== null) {
            $params[] = $spec->after->position;
        }
        $params[] = $limit;

        return new SqlQuery(
            <<<SQL
                SELECT DISTINCT s.owner_entry_id AS d FROM $source
                    $scopeJoin
                    WHERE $seek->condition
                    $namingContextClause
                    $scopeClause
                    $subentryClause
                    $seekClause
                    ORDER BY s.owner_entry_id
                    LIMIT ?
                SQL,
            $params,
        );
    }

    /**
     * The DN scope a candidate is checked against through its entry, or an empty query when every entry is in scope.
     */
    private function candidateScope(ListQuerySpec $spec): SqlQuery
    {
        $base = $spec->base();

        // Only a root-spanning list carries reserved contexts to skip.
        if ($base === '') {
            return $this->excludedSuffixClause(
                $spec->scope->excludedSuffixes,
                'scope.lc_dn',
            );
        }

        // The candidates are already read within the context, which holds exactly the entries below its root.
        if ($spec->readsWholeContext()) {
            return new SqlQuery('');
        }
        $query = new SqlQuery(
            "(scope.lc_dn = ? OR scope.lc_dn LIKE ? ESCAPE '!')",
            [
                $base,
                DescendantScope::DnSuffix->bindingFor($base),
            ],
        );
        $namingContext = $this->namingContextClause(
            $spec->namingContextId(),
            'scope.naming_context_id',
        );

        return $namingContext->sql === ''
            ? $query
            : $query->appending(
                ' AND ' . $namingContext->sql,
                $namingContext->params,
            );
    }

    /**
     * Each seek's candidates merged back into key order and cut to the limit again.
     *
     * @param list<SidecarLeaf> $seeks
     */
    private function mergedCandidates(
        array $seeks,
        ListQuerySpec $spec,
        int $limit,
    ): SqlQuery {
        $arms = [];
        $params = [];

        foreach ($seeks as $index => $seek) {
            $arm = $this->candidatesOf(
                $seek,
                $spec,
                $limit,
            );
            $arms[] = "SELECT a$index.d FROM ($arm->sql) a$index";
            array_push(
                $params,
                ...$arm->params,
            );
        }
        $params[] = $limit;

        return new SqlQuery(
            'SELECT u.d FROM (' . implode(
                ' UNION ',
                $arms,
            ) . ') u ORDER BY u.d LIMIT ?',
            $params,
        );
    }

    /**
     * Keep stored attributes out of the sort over all the children of a parent.
     */
    private function tryBuildChildBatch(ListQuerySpec $spec): ?SqlQuery
    {
        if (!$this->shouldLimitChildKeysFirst($spec)) {
            return null;
        }
        $keys = $this->buildKeys(
            $spec,
            $spec->limit,
        );
        $entries = $this->dialect->queryFetchAll($spec->entryColumns());

        return new SqlQuery(
            "$entries JOIN ($keys->sql) child_keys USING (entry_id) ORDER BY child_keys.entry_id",
            $keys->params,
        );
    }

    /**
     * @phpstan-assert-if-true =int $spec->limit
     */
    private function shouldLimitChildKeysFirst(ListQuerySpec $spec): bool
    {
        return !$spec->scope->subtree
            && $spec->limit !== null
            && $this->dialect->limitsChildKeysFirst($spec->limit);
    }

    private function buildOrderedList(ListQuerySpec $spec): SqlQuery
    {
        $query = $this->baseQuery(
            $spec,
            $spec->entryColumns(),
        )->appending(' ORDER BY entry_id');

        // Binding the limit lets different client size limits share one prepared statement.
        return $spec->limit === null
            ? $query
            : $query->appending(
                ' LIMIT ?',
                [$spec->limit],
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
        $excluded = $this->excludedSuffixClause(
            $spec->scope->excludedSuffixes,
            'lc_dn',
        );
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
            $base === '' => $this->buildRowScopedQuery(
                $spec->filter,
                $subentryCondition,
                $excluded,
                $seek,
                $columns,
            ),
            // A context holds exactly the entries below its root, so its key alone scopes a list based there.
            $this->scopesByKeyAlone($spec) => $this->buildRowScopedQuery(
                $spec->filter,
                $subentryCondition,
                $this->namingContextClause(
                    $spec->namingContextId(),
                    'naming_context_id',
                ),
                $seek,
                $columns,
            ),
            $this->walksParentLinks($spec) => $this->buildParentLinkQuery(
                $base,
                $subentryCondition,
                $seek,
                $columns,
            ),
            default => $this->buildSuffixScopedQuery(
                $base,
                $spec->filter,
                $subentryCondition,
                $seek,
                $columns,
                $spec->namingContextId(),
            ),
        };
    }

    /**
     * Whether the list reads its whole naming context, scoped by the context's key in place of a DN suffix or tree walk.
     */
    private function scopesByKeyAlone(ListQuerySpec $spec): bool
    {
        return $spec->readsWholeContext()
            && ($spec->filter === null || $this->dialect->filtersWholeContextByKey());
    }

    /**
     * A bounded subtree search driven by a sidecar leaf or a small union of equality seeks.
     */
    private function tryBuildStreamingQuery(ListQuerySpec $spec): ?SqlQuery
    {
        if (!$this->isBoundedSubtreeWithFilter($spec)) {
            return null;
        }

        $filter = $spec->filter;
        $separate = $this->seeksEach($filter);
        if (!$separate && $filter->sidecarCondition === null) {
            return null;
        }

        return $this->buildStreamingQuery(
            $separate
                ? $filter->sidecarSeeks
                : [new SidecarLeaf(
                    $filter->sidecarCondition,
                    $filter->params,
                )],
            $spec,
        );
    }

    /**
     * @phpstan-assert-if-true =SqlFilterResult $spec->filter
     */
    private function isBoundedSubtreeWithFilter(ListQuerySpec $spec): bool
    {
        return $spec->scope->subtree
            && $spec->limit !== null
            && $spec->filter !== null;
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

    /**
     * A list whose scope each row's own columns decide, with no tree to walk or DN suffix to match.
     */
    private function buildRowScopedQuery(
        ?SqlFilterResult $filterResult,
        ?string $subentryCondition,
        SqlQuery $scope,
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

        if ($scope->sql !== '') {
            $conditions[] = $scope->sql;
            $params = array_merge(
                $params,
                $scope->params,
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

    /**
     * The keys of a subtree its stored parent links reach.
     *
     * @throws RuntimeException when asked for more than the keys.
     */
    private function buildParentLinkQuery(
        string $base,
        ?string $subentryCondition,
        ?SqlQuery $seek,
        ListColumns $columns,
    ): SqlQuery {
        if ($columns !== ListColumns::Keys) {
            throw new RuntimeException('A subtree walked by its parent links is read by its keys.');
        }
        $query = new SqlQuery(
            $this->dialect->querySubtree(),
            [$base],
        );

        if ($subentryCondition !== null) {
            $query = $query->appending(' WHERE ' . $subentryCondition);
        }

        return $this->appendSeek(
            $query,
            $seek,
            $subentryCondition !== null,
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
        ?int $namingContextId = null,
    ): SqlQuery {
        $fetchAll = $this->dialect->queryFetchAll($columns);
        $filterClause = $filterResult !== null
            ? "($filterResult->sql) AND"
            : '';
        $namingContext = $this->namingContextClause(
            $namingContextId,
            'naming_context_id',
        );
        $namingContextClause = $namingContext->sql === ''
            ? ''
            : "AND $namingContext->sql";
        $subentryClause = $subentryCondition !== null
            ? "AND $subentryCondition"
            : '';
        $sql = <<<SQL
            $fetchAll WHERE $filterClause
            (lc_dn = ? OR lc_dn LIKE ? ESCAPE '!')
            $namingContextClause
            $subentryClause
            SQL;

        $params = $filterResult->params ?? [];
        $params[] = $base;
        $params[] = DescendantScope::DnSuffix->bindingFor($base);
        array_push(
            $params,
            ...$namingContext->params,
        );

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
    private function excludedSuffixClause(
        array $excludedSuffixes,
        string $dnColumn,
    ): SqlQuery {
        $conditions = [];
        $params = [];
        foreach ($excludedSuffixes as $suffix) {
            $normalized = $suffix->normalizedString();
            $conditions[] = "$dnColumn <> ? AND $dnColumn NOT LIKE ? ESCAPE '!'";
            $params[] = $normalized;
            $params[] = DescendantScope::DnSuffix->bindingFor($normalized);
        }

        return new SqlQuery(
            implode(' AND ', $conditions),
            $params,
        );
    }

    /**
     * The equality pruning a scope to one naming context, or an empty query when the search spans contexts.
     */
    private function namingContextClause(
        ?int $namingContextId,
        string $column,
    ): SqlQuery {
        if ($namingContextId === null) {
            return new SqlQuery('');
        }

        return new SqlQuery(
            "$column = ?",
            [$namingContextId],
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
        $namingContext = $this->namingContextClause(
            $spec->namingContextId(),
            'naming_context_id',
        );

        if ($spec->readsWholeContext()) {
            return $namingContext;
        }
        $query = new SqlQuery(
            "(lc_dn = ? OR lc_dn LIKE ? ESCAPE '!')",
            [
                $base,
                DescendantScope::DnSuffix->bindingFor($base),
            ],
        );

        return $namingContext->sql === ''
            ? $query
            : $query->appending(
                ' AND ' . $namingContext->sql,
                $namingContext->params,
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
