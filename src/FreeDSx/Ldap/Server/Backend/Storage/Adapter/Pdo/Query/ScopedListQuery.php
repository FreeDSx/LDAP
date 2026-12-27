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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\DescendantScope;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\ListColumns;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Pause\NoStatementPause;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Pause\StatementPauseInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;

use function array_filter;
use function implode;

/**
 * Selects the scoped and filtered rows shared by list reads and counts.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ScopedListQuery
{
    public function __construct(
        private PdoEntryListDialectInterface $dialect,
        private ListScopeConditions $conditions,
        private DescendantScope $subtreeScope = DescendantScope::ParentLinks,
        private StatementPauseInterface $pause = new NoStatementPause(),
    ) {}

    /**
     * @throws RuntimeException when a parent link walk is asked for more than keys.
     */
    public function build(
        ListQuerySpec $spec,
        ListColumns $columns,
    ): SqlQuery {
        return match ($this->descendants($spec)) {
            DescendantScope::ParentLinks => $this->parentLinks(
                $spec,
                $columns,
            ),
            DescendantScope::DnSuffix => $this->suffix(
                $spec,
                $columns,
            ),
            null => $this->rows(
                $spec,
                $columns,
            ),
        };
    }

    /**
     * A sort or count can skip the DN check when the value index covers the entire search.
     */
    public function matchingKeys(ListQuerySpec $spec): SqlQuery
    {
        if (!$this->canReadKeysFromValues($spec)) {
            return $this->build(
                $spec,
                ListColumns::Keys,
            );
        }

        return $this->keysFromValues(
            $spec,
            $spec->filter,
        );
    }

    public function walksParentLinks(ListQuerySpec $spec): bool
    {
        return $this->descendants($spec) === DescendantScope::ParentLinks;
    }

    /**
     * A parent key or a whole naming context can scope the rows without a descendant search.
     */
    private function descendants(ListQuerySpec $spec): ?DescendantScope
    {
        if (!$spec->scope->subtree || $spec->base() === '') {
            return null;
        }
        if ($spec->readsWholeContext() && ($spec->filter === null || $this->dialect->filtersWholeContextByKey())) {
            return null;
        }

        return $spec->filter === null
            ? $this->subtreeScope
            : DescendantScope::DnSuffix;
    }

    /**
     * @phpstan-assert-if-true =SqlFilterResult $spec->filter
     */
    private function canReadKeysFromValues(ListQuerySpec $spec): bool
    {
        return $spec->readsWholeContext()
            && $this->descendants($spec) === DescendantScope::DnSuffix
            && $spec->filter?->sidecarCondition !== null
            && $spec->filter->isExact;
    }

    private function keysFromValues(
        ListQuerySpec $spec,
        SqlFilterResult $filter,
    ): SqlQuery {
        $context = $this->conditions->namingContext(
            $spec,
            's.naming_context_id',
        );
        $visibility = $this->visibilityClause(
            $spec,
            's.owner_entry_id',
        );

        return new SqlQuery(
            <<<SQL
                SELECT DISTINCT s.owner_entry_id AS entry_id
                FROM entry_attribute_values s
                WHERE ($filter->sidecarCondition)
                  AND $context->sql
                  $visibility
                SQL,
            [...$filter->params, ...$context->params],
        );
    }

    private function rows(
        ListQuerySpec $spec,
        ListColumns $columns,
    ): SqlQuery {
        $children = !$spec->scope->subtree;
        $select = $children
            ? $this->dialect->queryFetchChildren($columns)
            : $this->dialect->queryFetchAll($columns);
        $where = $this->rowConditions($spec);
        $params = $children
            ? [$spec->base(), ...$where->params]
            : $where->params;

        return $this->appendSeek(
            new SqlQuery(
                $select . $where->sql,
                $params,
            ),
            $spec,
            $children || $where->sql !== '',
        );
    }

    private function rowConditions(ListQuerySpec $spec): SqlQuery
    {
        $scope = $spec->scope->subtree && $spec->base() !== ''
            ? $this->conditions->namingContext($spec)
            : $this->conditions->excludedSuffixes($spec);
        $conditions = $this->pause->before(implode(
            ' AND ',
            array_filter([
                $this->rowFilter($spec),
                $this->conditions->subentries($spec),
                $scope->sql,
            ]),
        ));

        if ($conditions === '') {
            return new SqlQuery('');
        }
        $prefix = $spec->scope->subtree
            ? ' WHERE '
            : ' AND ';

        return new SqlQuery(
            $prefix . $conditions,
            [...($spec->filter->params ?? []), ...$scope->params],
        );
    }

    private function rowFilter(ListQuerySpec $spec): string
    {
        $filter = $spec->filter;
        if ($filter === null) {
            return '';
        }

        // A correlated check can stop with the child scan instead of reading every match in the directory.
        $sql = $spec->scope->subtree
            ? $filter->sql
            : $filter->correlatedSql ?? $filter->sql;

        return "($sql)";
    }

    private function parentLinks(
        ListQuerySpec $spec,
        ListColumns $columns,
    ): SqlQuery {
        if ($columns !== ListColumns::Keys) {
            throw new RuntimeException('A subtree walked by its parent links is read by its keys.');
        }
        $query = new SqlQuery(
            $this->dialect->querySubtree(),
            [$spec->base()],
        );

        $conditions = $this->pause->before($this->conditions->subentries($spec) ?? '');

        if ($conditions !== '') {
            $query = $query->appending(' WHERE ' . $conditions);
        }

        return $this->appendSeek(
            $query,
            $spec,
            $conditions !== '',
        );
    }

    private function suffix(
        ListQuerySpec $spec,
        ListColumns $columns,
    ): SqlQuery {
        $base = $spec->base();
        $select = $this->dialect->queryFetchAll($columns);
        $filter = $spec->filter === null
            ? ''
            : '(' . $spec->filter->sql . ') AND';
        $context = $this->conditions->namingContext($spec);
        $contextClause = $context->sql === ''
            ? ''
            : "AND $context->sql";
        $visibility = $this->visibilityClause($spec);
        $matched = $this->pause->before("$filter (lc_dn = ? OR lc_dn LIKE ? ESCAPE '!')");
        $query = new SqlQuery(
            <<<SQL
                $select WHERE $matched
                $contextClause
                $visibility
                SQL,
            [
                ...($spec->filter->params ?? []),
                $base,
                DescendantScope::DnSuffix->bindingFor($base),
                ...$context->params,
            ],
        );

        return $this->appendSeek(
            $query,
            $spec,
            true,
        );
    }

    private function visibilityClause(
        ListQuerySpec $spec,
        string $keyColumn = 'entry_id',
    ): string {
        $subentries = $this->conditions->subentries(
            $spec,
            $keyColumn,
        );

        return $subentries === null
            ? ''
            : "AND $subentries";
    }

    private function appendSeek(
        SqlQuery $query,
        ListQuerySpec $spec,
        bool $hasWhere,
    ): SqlQuery {
        // Sorted lists resume by position instead of entry key.
        if ($spec->after === null || $spec->sortKeys !== []) {
            return $query;
        }

        return $query->appending(
            $hasWhere
                ? ' AND entry_id > ?'
                : ' WHERE entry_id > ?',
            [$spec->after->position],
        );
    }
}
