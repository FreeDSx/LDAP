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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SidecarLeaf;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;

use function array_filter;
use function array_push;
use function count;
use function implode;

/**
 * Lists entries or their keys in ascending key order.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class UnsortedListQueries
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
    public function entries(ListQuerySpec $spec): SqlQuery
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
    public function keys(
        ListQuerySpec $spec,
        int $count,
    ): SqlQuery {
        if ($spec->sortKeys !== []) {
            throw new RuntimeException('A sorted list is read by its sorted keys.');
        }
        $seeks = $this->seeksOf($spec);

        return $seeks === []
            ? $this->scoped->build(
                $spec,
                ListColumns::Keys,
            )->appending(
                ' ORDER BY entry_id LIMIT ?',
                [$count],
            )
            : $this->candidates(
                $seeks,
                $spec,
                $count,
            );
    }

    /**
     * Reads each seek's candidates in key order up to the list's limit.
     *
     * @param non-empty-list<SidecarLeaf> $seeks
     */
    public function streaming(
        array $seeks,
        ListQuerySpec $spec,
    ): SqlQuery {
        $candidates = $this->candidates(
            $seeks,
            $spec,
            $spec->limit ?? throw new RuntimeException('A streaming list query requires a row bound.'),
        );
        $fetchAll = $this->dialect->queryFetchAll($spec->entryColumns());

        // MySQL and MariaDB reject LIMIT directly inside IN.
        return new SqlQuery(
            <<<SQL
                $fetchAll
                WHERE entry_id IN (SELECT t.d FROM ($candidates->sql) t)
                ORDER BY entry_id
                SQL,
            $candidates->params,
            $candidates->isLong,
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
            && ($filter->sidecarCondition !== null || !$this->dialect->readsSubqueriesWhole());
    }

    /**
     * The seeks that lead a subtree search, or none when its filter has no such form.
     *
     * @return list<SidecarLeaf>
     */
    private function seeksOf(ListQuerySpec $spec): array
    {
        $filter = $spec->filter;
        if ($filter === null || !$spec->scope->subtree) {
            return [];
        }
        if ($this->seeksEach($filter)) {
            return $filter->sidecarSeeks;
        }

        return $filter->sidecarCondition === null
            ? []
            : [new SidecarLeaf(
                $filter->sidecarCondition,
                $filter->params,
            )];
    }

    /**
     * @param non-empty-list<SidecarLeaf> $seeks
     */
    private function candidates(
        array $seeks,
        ListQuerySpec $spec,
        int $limit,
    ): SqlQuery {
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

        return new SqlQuery(
            $candidates->sql,
            $candidates->params,
            $spec->filter?->isBroad === true,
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
        $scope = $this->conditions->forCandidate($spec);
        $source = $this->dialect->sidecarByValue($namingContext->sql !== '');
        $scopeJoin = $scope->sql === ''
            ? ''
            : $this->dialect->joinInOrder() . ' entries scope ON scope.entry_id = s.owner_entry_id';
        $conditions = $this->candidateConditions(
            $spec,
            $namingContext,
            $scope,
        );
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
                SELECT DISTINCT s.owner_entry_id AS d
                FROM $source
                $scopeJoin
                WHERE $seek->condition
                $conditions
                ORDER BY s.owner_entry_id
                LIMIT ?
                SQL,
            $params,
        );
    }

    /**
     * Scope, visibility and the cursor must apply before the limit is spent on candidates.
     */
    private function candidateConditions(
        ListQuerySpec $spec,
        SqlQuery $namingContext,
        SqlQuery $scope,
    ): string {
        $conditions = array_filter([
            $namingContext->sql,
            $scope->sql,
            $this->conditions->subentries(
                $spec,
                's.owner_entry_id',
            ),
            $spec->after === null
                ? null
                : 's.owner_entry_id > ?',
        ]);

        return $conditions === []
            ? ''
            : 'AND ' . implode(
                ' AND ',
                $conditions,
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
        $union = implode(
            ' UNION ',
            $arms,
        );

        return new SqlQuery(
            <<<SQL
                SELECT u.d FROM ($union) u
                ORDER BY u.d
                LIMIT ?
                SQL,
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
        $keys = $this->keys(
            $spec,
            $spec->limit,
        );
        $entries = $this->dialect->queryFetchAll($spec->entryColumns());

        return new SqlQuery(
            <<<SQL
                $entries
                JOIN ($keys->sql) child_keys USING (entry_id)
                ORDER BY child_keys.entry_id
                SQL,
            $keys->params,
            $keys->isLong,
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
        $seeks = $spec->limit === null
            ? []
            : $this->seeksOf($spec);

        return $seeks === []
            ? null
            : $this->streaming(
                $seeks,
                $spec,
            );
    }
}
