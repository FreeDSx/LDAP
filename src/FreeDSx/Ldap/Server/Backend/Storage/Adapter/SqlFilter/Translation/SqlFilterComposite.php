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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterShape;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SidecarLeaf;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterUtility;

use function array_push;
use function array_values;
use function count;

/**
 * Combines translated SQL filter arms and deduplicates identical parameterless siblings.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class SqlFilterComposite
{
    /**
     * Joins translated arms with the operator, exact only when every arm is exact and the set is complete.
     *
     * @param non-empty-list<SqlFilterResult> $children
     */
    public static function combine(
        array $children,
        string $operator,
        bool $isComplete = true,
    ): SqlFilterResult {
        $parts = [];
        $correlatedParts = [];
        $shapes = [];
        $params = [];
        $isExact = $isComplete;
        $allCorrelatable = true;

        foreach ($children as $child) {
            $parts[] = '(' . $child->sql . ')';
            $shapes[] = $child->shape;
            array_push(
                $params,
                ...$child->params,
            );
            $isExact = $isExact && $child->isExact;

            if ($child->correlatedSql === null) {
                $allCorrelatable = false;
            } else {
                $correlatedParts[] = '(' . $child->correlatedSql . ')';
            }
        }

        return new SqlFilterResult(
            SqlFilterUtility::grouped(
                $parts,
                $operator,
            ),
            $params,
            isExact: $isExact,
            shape: $operator === 'AND'
                ? FilterShape::all($shapes)
                : FilterShape::any($shapes),
            correlatedSql: $allCorrelatable
                ? SqlFilterUtility::grouped(
                    $correlatedParts,
                    $operator,
                )
                : null,
            sidecarSeeks: $operator === 'OR' ? self::combinedSeeks($children) : [],
        );
    }

    /**
     * Returns the single arm directly, joins multiple storage arms with OR, or null when empty.
     *
     * @param list<SqlFilterResult> $arms
     */
    public static function orAll(array $arms): ?SqlFilterResult
    {
        return match (count($arms)) {
            0 => null,
            1 => $arms[0],
            default => self::combine(
                $arms,
                'OR',
            ),
        };
    }

    /**
     * Collapses duplicate parameterless siblings into their first occurrence while keeping exactness conservative.
     *
     * @param list<SqlFilterResult> $results
     *
     * @return ($results is non-empty-list<SqlFilterResult> ? non-empty-list<SqlFilterResult> : list<SqlFilterResult>)
     */
    public static function deduplicateParameterless(array $results): array
    {
        $deduplicated = [];
        $seenBySql = [];

        foreach ($results as $result) {
            if ($result->params !== []) {
                $deduplicated[] = $result;

                continue;
            }

            if (!isset($seenBySql[$result->sql])) {
                $seenBySql[$result->sql] = count($deduplicated);
                $deduplicated[] = $result;

                continue;
            }
            $index = $seenBySql[$result->sql];

            if (!$result->isExact && $deduplicated[$index]->isExact) {
                $deduplicated[$index] = $deduplicated[$index]->inexact();
            }
        }

        return array_values($deduplicated);
    }

    /**
     * @param non-empty-list<SqlFilterResult> $children
     * @return list<SidecarLeaf>
     */
    private static function combinedSeeks(array $children): array
    {
        $seeks = [];

        foreach ($children as $child) {
            if ($child->sidecarSeeks === []) {
                return [];
            }
            array_push(
                $seeks,
                ...$child->sidecarSeeks,
            );
        }

        return $seeks;
    }
}
