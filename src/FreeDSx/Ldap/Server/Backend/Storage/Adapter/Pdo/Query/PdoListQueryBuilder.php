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

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoEntryListDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\ListColumns;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SortKeySpec;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\LeafRows;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SidecarLeaf;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;

use function array_push;
use function count;
use function implode;

/**
 * Builds queries for unsorted reads, sorted keys and filter selectivity.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class PdoListQueryBuilder
{
    /**
     * The most values a leaf may hold and still read each on its own.
     */
    public const MAX_SEEKS = 8;

    public function __construct(
        private PdoEntryListDialectInterface $dialect,
        private ScopedListQuery $scoped,
        private ListScopeConditions $conditions,
    ) {}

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
        return $this->scoped->walksParentLinks($spec);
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

        return $this->scoped->build(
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
            $this->scoped->build(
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
        $scope = $this->conditions->forEntry($spec);

        if ($scope->sql !== '') {
            $conditions[] = $scope->sql;
            array_push(
                $params,
                ...$scope->params,
            );
        }
        $excluded = $this->conditions->excludedSuffixes($spec);

        if ($excluded->sql !== '') {
            $conditions[] = $excluded->sql;
            array_push(
                $params,
                ...$excluded->params,
            );
        }
        $subentryCondition = $this->conditions->subentries($spec);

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
        $namingContext = $this->conditions->namingContext(
            $spec,
            's.naming_context_id',
        );
        $namingContextClause = $namingContext->sql === ''
            ? ''
            : "AND $namingContext->sql";
        $source = $this->dialect->sidecarByValue($namingContext->sql !== '');
        $scope = $this->conditions->forCandidate($spec);

        // The scope is checked through each candidate's entry, as the sidecar holds no DN.
        $scopeJoin = $scope->sql === ''
            ? ''
            : $this->dialect->joinInOrder() . ' entries scope ON scope.entry_id = s.owner_entry_id';
        $scopeClause = $scope->sql === ''
            ? ''
            : "AND $scope->sql";

        // Applied inside the candidate select, since the limit below it would otherwise be spent on excluded rows.
        $subentryCondition = $this->conditions->subentries(
            $spec,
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
        $query = $this->scoped->build(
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
}
