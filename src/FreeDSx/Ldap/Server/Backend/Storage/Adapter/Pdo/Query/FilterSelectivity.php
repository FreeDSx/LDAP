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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterShape;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterShapeKind;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\LeafRows;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SidecarLeaf;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;

use function array_map;
use function ceil;
use function sqrt;

/**
 * Plans how a filter's entries are read in key order: by its matches, or by walking the entries in stretches.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class FilterSelectivity
{
    public function __construct(
        private PdoConnection $connection,
        private PdoListQueryBuilder $queryBuilder,
    ) {}

    /**
     * The rows the leaves match between them within the naming context, when given, counted no further than the cap.
     *
     * @param list<SidecarLeaf> $leaves
     */
    public function countTogether(
        array $leaves,
        int $cap,
        ?int $namingContextId = null,
    ): int {
        return $this->sumOf(
            array_map(
                static fn(SidecarLeaf $leaf): FilterShape => FilterShape::counted($leaf->rows($namingContextId)),
                $leaves,
            ),
            $cap,
        ) ?? $cap;
    }

    /**
     * The walk in key order a broad filter's batches take, or null where reading the filter's matches is cheaper.
     */
    public function walkOf(
        SqlFilterResult $filter,
        int $batchSize,
    ): ?EntryWalk {
        $check = $this->checkOf($filter);

        if ($check === null) {
            return null;
        }
        $lastKey = $this->lastKey();

        if ($lastKey === 0) {
            return null;
        }
        $switchPoint = self::switchPoint(
            $batchSize,
            $lastKey,
        );
        // Each negation and OR arm is tested on most entries the walk reaches: a wider check needs more matches to pay.
        $walkPoint = self::switchPoint(
            $batchSize,
            $lastKey,
            $filter->shape->testsPerEntry(),
        );
        $cost = $this->costOf(
            $this->readShape($filter),
            $walkPoint,
        );

        return $cost !== null && $cost < $walkPoint
            ? null
            : new EntryWalk(
                $check,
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
     * The shape as reading its matches scans it, within the naming context the filter was translated for.
     */
    private function readShape(SqlFilterResult $filter): FilterShape
    {
        // Only a dialect reading value sets whole walks a composite, and only such a dialect scopes its sets.
        return $filter->namingContextId === null
            ? $filter->shape
            : $filter->shape->withinContext($filter->namingContextId);
    }

    /**
     * The filter as a check on each entry, or null where walking cannot pay off however much it matches.
     */
    private function checkOf(SqlFilterResult $filter): ?SqlQuery
    {
        $leaf = $filter->shape->driver;

        if ($leaf !== null) {
            return $this->queryBuilder->seeksEach($filter)
                ? null
                : $this->queryBuilder->perRowCheck($leaf);
        }

        // Walking only pays off where each batch would otherwise re-read a composite's sets whole.
        if (!$this->queryBuilder->readsSubqueriesWhole() || !$filter->shape->isComposite()) {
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
     * The rows deciding a walk, counted up to the cap: the filter's bound on matches, else the sets it reads.
     */
    private function costOf(
        FilterShape $shape,
        int $cap,
    ): ?int {
        // A negation bounds nothing it matches, and is weighed instead by every set reading it builds.
        return match ($shape->kind) {
            FilterShapeKind::Not => $this->sumOf(
                $shape->sets(),
                $cap,
            ),
            FilterShapeKind::All => $this->leastOf(
                $shape->parts,
                $cap,
            ) ?? $this->sumOf(
                $shape->sets(),
                $cap,
            ),
            default => $this->estimate(
                $shape,
                $cap,
            ),
        };
    }

    /**
     * The most entries the shape can match, counted no further than the cap, or null where it cannot tell.
     */
    private function estimate(
        FilterShape $shape,
        int $cap,
    ): ?int {
        return match ($shape->kind) {
            FilterShapeKind::Leaf => $shape->rows === null
                ? null
                : $this->count(
                    $shape->rows,
                    $cap,
                ),
            FilterShapeKind::Nothing => 0,
            FilterShapeKind::All => $this->leastOf(
                $shape->parts,
                $cap,
            ),
            FilterShapeKind::Any => $this->sumOf(
                $shape->parts,
                $cap,
            ),
            FilterShapeKind::Check,
            FilterShapeKind::Not => null,
        };
    }

    /**
     * An AND's bound, its narrowest part storage can count, or null when it can count none.
     *
     * @param list<FilterShape> $parts
     */
    private function leastOf(
        array $parts,
        int $cap,
    ): ?int {
        $least = null;

        foreach ($parts as $part) {
            $least = $this->estimate(
                $part,
                $least ?? $cap,
            ) ?? $least;

            if ($least === 0) {
                return 0;
            }
        }

        return $least;
    }

    /**
     * The parts' bounds summed, counted no further than the cap, or null when one cannot be told.
     *
     * @param list<FilterShape> $parts
     */
    private function sumOf(
        array $parts,
        int $cap,
    ): ?int {
        $sum = 0;

        foreach ($parts as $part) {
            $matches = $this->estimate(
                $part,
                $cap - $sum,
            );

            if ($matches === null) {
                return null;
            }
            $sum += $matches;

            if ($sum >= $cap) {
                return $cap;
            }
        }

        return $sum;
    }

    private function count(
        LeafRows $rows,
        int $cap,
    ): int {
        $query = $this->queryBuilder->buildLeafCount(
            $rows,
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
     * The matches at which walking the entries, testing each as given, and reading each match cost a batch the same.
     */
    private static function switchPoint(
        int $batchSize,
        int $lastKey,
        int $testsPerEntry = 1,
    ): int {
        return (int) ceil(sqrt($batchSize * $lastKey * $testsPerEntry));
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
