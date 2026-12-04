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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SidecarLeaf;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;

use function ceil;
use function sqrt;

/**
 * Plans how a filter leaf's entries are read in key order: by its matches, or by walking the entries in stretches.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class LeafSelectivity
{
    public function __construct(
        private PdoConnection $connection,
        private PdoListQueryBuilder $queryBuilder,
    ) {}

    /**
     * The rows the leaf matches, counted no further than the cap.
     */
    public function count(
        SidecarLeaf $leaf,
        int $cap,
    ): int {
        $query = $this->queryBuilder->buildLeafCount(
            $leaf,
            $cap,
        );

        return $this->connection
            ->execute(
                $query->sql,
                $query->params,
            )
            ->fetchIntColumn() ?? 0;
    }

    /**
     * The walk in key order a broad leaf's batches take, or null where reading the leaf's matches alone is cheaper.
     */
    public function walkOf(
        SqlFilterResult $filter,
        int $batchSize,
    ): ?EntryWalk {
        $condition = $filter->sidecarCondition;

        if ($condition === null || $this->queryBuilder->seeksEach($filter)) {
            return null;
        }
        $lastKey = $this->lastKey();

        if ($lastKey === 0) {
            return null;
        }
        $leaf = new SidecarLeaf(
            $condition,
            $filter->params,
        );
        $switchPoint = self::switchPoint(
            $batchSize,
            $lastKey,
        );
        $matches = $this->count(
            $leaf,
            $switchPoint,
        );

        return $matches < $switchPoint
            ? null
            : new EntryWalk(
                $leaf,
                $switchPoint,
            );
    }

    /**
     * The key a walk from the cursor stops at, or null when fewer entries than its budget follow.
     */
    public function walkBoundary(
        EntryWalk $walk,
        ?PageCursor $after,
    ): ?int {
        $query = $this->queryBuilder->buildWalkBoundary(
            $after,
            $walk->budget,
        );

        return $this->connection
            ->execute(
                $query->sql,
                $query->params,
            )
            ->fetchIntColumn();
    }

    /**
     * The matches at which walking the entries and reading each match cost a batch the same, if spread evenly.
     */
    private static function switchPoint(
        int $batchSize,
        int $lastKey,
    ): int {
        return (int) ceil(sqrt($batchSize * $lastKey));
    }

    private function lastKey(): int
    {
        $query = $this->queryBuilder->buildLastKey();

        return $this->connection
            ->execute(
                $query->sql,
                $query->params,
            )
            ->fetchIntColumn() ?? 0;
    }
}
