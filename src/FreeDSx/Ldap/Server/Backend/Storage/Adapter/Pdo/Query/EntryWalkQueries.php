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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\LeafRows;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SidecarLeaf;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;

use function array_filter;
use function implode;

/**
 * Probes a filter's matches and walks the entries in key order a batch at a time.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class EntryWalkQueries
{
    public function __construct(
        private PdoEntryListDialectInterface $dialect,
        private ListScopeConditions $conditions,
    ) {}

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

    public function compositeCheck(SqlFilterResult $filter): ?SqlQuery
    {
        // Walking only pays off where each batch would otherwise re-read a composite's sets whole.
        if (!$this->dialect->readsSubqueriesWhole() || !$filter->shape->isComposite()) {
            return null;
        }

        return $filter->correlatedSql === null
            ? null
            : new SqlQuery(
                $filter->correlatedSql,
                $filter->params,
            );
    }

    /**
     * The listed entries in key order, each passing a per-row check, up to a boundary key when given.
     */
    public function entries(
        SqlQuery $check,
        ListQuerySpec $spec,
        ?int $boundary,
    ): SqlQuery {
        $limit = $spec->limit ?? throw new RuntimeException(
            'A walk over the entries requires a row bound.',
        );
        $query = $this->matchingEntries(
            $check,
            $spec,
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
    public function boundary(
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
    public function lastKey(): SqlQuery
    {
        return new SqlQuery('SELECT MAX(entry_id) FROM entries');
    }

    /**
     * The rows a leaf matches, counted no further than the cap.
     */
    public function leafCount(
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

    private function matchingEntries(
        SqlQuery $check,
        ListQuerySpec $spec,
    ): SqlQuery {
        $scope = $this->conditions->forEntry($spec);
        $excluded = $this->conditions->excludedSuffixes($spec);
        $conditions = array_filter([
            "($check->sql)",
            $scope->sql,
            $excluded->sql,
            $this->conditions->subentries($spec),
        ]);

        return new SqlQuery(
            $this->dialect->queryFetchAll($spec->entryColumns()) . ' WHERE ' . implode(
                ' AND ',
                $conditions,
            ),
            [...$check->params, ...$scope->params, ...$excluded->params],
        );
    }
}
