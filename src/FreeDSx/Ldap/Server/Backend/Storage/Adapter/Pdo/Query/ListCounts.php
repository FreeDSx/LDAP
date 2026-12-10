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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\NamingContext\NamingContextScope;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterTranslatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;

/**
 * Counts what a list holds without reading it, wherever SQL alone decides the filter.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ListCounts
{
    public function __construct(
        private PdoConnection $connection,
        private PdoListQueryBuilder $queryBuilder,
        private FilterTranslatorInterface $translator,
        private SqlSortKeys $sortKeys,
    ) {}

    /**
     * The entries the list holds up to one past its lookthrough limit, or null when SQL cannot decide the filter alone.
     */
    public function listed(
        StorageListOptions $options,
        ?NamingContextScope $namingContext = null,
    ): ?int {
        $filterResult = $this->exactFilterOf(
            $options,
            $namingContext,
        );

        if ($filterResult === null) {
            return null;
        }

        $query = $this->queryBuilder->buildCount(new ListQuerySpec(
            scope: $options->scope,
            filter: $filterResult,
            limit: $options->bounds->lookthroughCeiling(),
            namingContext: $namingContext,
        ));

        return $this->connection
            ->execute(
                $query->sql,
                $query->params,
            )
            ->fetchIntColumn();
    }

    /**
     * The entries ordered ahead of a typedown assertion on the primary sort key, or null when only reading can tell.
     */
    public function ahead(
        StorageListOptions $options,
        string $assertion,
        ?NamingContextScope $namingContext = null,
    ): ?int {
        $primary = $options->sortKeys[0] ?? null;

        if ($primary === null) {
            return null;
        }

        $boundary = $this->sortKeys->boundaryOf(
            $primary,
            $assertion,
        );

        if ($boundary === null) {
            return null;
        }

        $filterResult = $this->exactFilterOf(
            $options,
            $namingContext,
        );

        if ($filterResult === null) {
            return null;
        }

        $query = $this->queryBuilder->buildAheadCount(
            new ListQuerySpec(
                scope: $options->scope,
                filter: $filterResult,
                limit: null,
                namingContext: $namingContext,
            ),
            $boundary,
        );

        return $this->connection
            ->execute(
                $query->sql,
                $query->params,
            )
            ->fetchIntColumn();
    }

    /**
     * The filter's SQL form when SQL decides it alone, the only kind a count can rely on.
     */
    private function exactFilterOf(
        StorageListOptions $options,
        ?NamingContextScope $namingContext,
    ): ?SqlFilterResult {
        $filterResult = $this->translator->translate(
            $options->filter,
            $namingContext?->key,
        );

        return $filterResult !== null && $filterResult->isExact
            ? $filterResult
            : null;
    }
}
