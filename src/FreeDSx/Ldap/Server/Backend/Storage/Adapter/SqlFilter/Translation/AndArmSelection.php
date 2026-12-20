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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterShapeKind;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;

use function array_keys;
use function array_sum;
use function array_values;
use function count;
use function ksort;
use function usort;

/**
 * The arms of an AND that storage checks within a budget of leaves, the rest left to the evaluator.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AndArmSelection
{
    /**
     * @param non-empty-list<SqlFilterResult> $arms
     */
    private function __construct(
        public array $arms,
        public bool $isComplete,
    ) {}

    /**
     * The arms that narrow best within the budget, kept in their filter order.
     *
     * @param non-empty-list<SqlFilterResult> $arms
     */
    public static function within(
        array $arms,
        int $budget,
    ): self {
        $leaves = [];

        foreach ($arms as $index => $arm) {
            $leaves[$index] = $arm->shape->leafCount();
        }

        // Trimming negations alone narrows nothing and only adds to the evaluator's work.
        if (array_sum($leaves) <= $budget || self::negationsAlone($arms)) {
            return new self(
                $arms,
                true,
            );
        }
        $ranked = self::ranked(
            $arms,
            $leaves,
        );
        $kept = [];

        foreach ($ranked as $index) {
            if ($leaves[$index] > $budget) {
                continue;
            }
            $kept[$index] = $arms[$index];
            $budget -= $leaves[$index];
        }

        // An oversized arm still narrows a read that would otherwise scan the whole scope.
        if ($kept === []) {
            $smallest = self::smallest(
                $ranked,
                $leaves,
            );
            $kept[$smallest] = $arms[$smallest];
        }
        ksort($kept);

        return new self(
            array_values($kept),
            count($kept) === count($arms),
        );
    }

    /**
     * The arms' positions, best narrowing first: values, other leaves, smaller composites, then negations.
     *
     * @param non-empty-list<SqlFilterResult> $arms
     * @param array<int, int> $leaves
     * @return non-empty-list<int>
     */
    private static function ranked(
        array $arms,
        array $leaves,
    ): array {
        $keys = [];

        foreach ($arms as $index => $arm) {
            $keys[$index] = [
                self::rank($arm),
                $leaves[$index],
                $index,
            ];
        }
        $order = array_keys($arms);

        usort(
            $order,
            static fn(
                int $a,
                int $b,
            ): int => $keys[$a] <=> $keys[$b],
        );

        return $order;
    }

    /**
     * @param list<SqlFilterResult> $arms
     */
    private static function negationsAlone(array $arms): bool
    {
        foreach ($arms as $arm) {
            if ($arm->shape->kind !== FilterShapeKind::Not) {
                return false;
            }
        }

        return true;
    }

    private static function rank(SqlFilterResult $arm): int
    {
        // Arms naming values narrow far more than a presence or a range.
        return match (true) {
            $arm->valuesOf !== null,
            $arm->shape->rows !== null && $arm->shape->driver === null => 0,
            $arm->shape->kind === FilterShapeKind::Not => 3,
            $arm->shape->isComposite() => 2,
            default => 1,
        };
    }

    /**
     * The position of the arm with the fewest leaves, the better ranked on a tie.
     *
     * @param non-empty-list<int> $ranked
     * @param array<int, int> $leaves
     */
    private static function smallest(
        array $ranked,
        array $leaves,
    ): int {
        $smallest = $ranked[0];

        foreach ($ranked as $index) {
            if ($leaves[$index] < $leaves[$smallest]) {
                $smallest = $index;
            }
        }

        return $smallest;
    }
}
