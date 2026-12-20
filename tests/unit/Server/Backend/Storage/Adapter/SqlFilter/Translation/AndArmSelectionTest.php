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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterShape;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation\AndArmSelection;
use PHPUnit\Framework\TestCase;

final class AndArmSelectionTest extends TestCase
{
    public function test_arms_within_the_budget_are_all_kept(): void
    {
        $arms = [
            self::composite(
                'all',
                3,
            ),
            self::negation('not'),
        ];

        self::assertEquals(
            [
                ['all', 'not'],
                true,
            ],
            self::outcome(AndArmSelection::within(
                $arms,
                4,
            )),
        );
    }

    public function test_arms_past_the_budget_are_kept_by_how_well_they_narrow_in_their_filter_order(): void
    {
        $arms = [
            self::negation('not'),
            self::composite(
                'three',
                3,
            ),
            self::composite(
                'two',
                2,
            ),
            self::presence('present'),
            self::value('value'),
        ];

        self::assertEquals(
            [
                ['two', 'present', 'value'],
                false,
            ],
            self::outcome(AndArmSelection::within(
                $arms,
                4,
            )),
        );
    }

    public function test_an_arm_that_does_not_fit_is_skipped_for_a_later_one_that_does(): void
    {
        $arms = [
            self::composite(
                'three',
                3,
            ),
            self::negation('not'),
        ];

        self::assertEquals(
            [
                ['not'],
                false,
            ],
            self::outcome(AndArmSelection::within(
                $arms,
                2,
            )),
        );
    }

    public function test_the_smallest_arm_is_kept_when_none_fits(): void
    {
        $arms = [
            self::composite(
                'five',
                5,
            ),
            self::composite(
                'four',
                4,
            ),
        ];

        self::assertEquals(
            [
                ['four'],
                false,
            ],
            self::outcome(AndArmSelection::within(
                $arms,
                3,
            )),
        );
    }

    public function test_a_single_arm_past_the_budget_is_kept_whole(): void
    {
        $arms = [
            self::composite(
                'five',
                5,
            ),
        ];

        self::assertEquals(
            [
                ['five'],
                true,
            ],
            self::outcome(AndArmSelection::within(
                $arms,
                3,
            )),
        );
    }

    public function test_negations_alone_are_all_kept_past_the_budget(): void
    {
        $arms = [
            self::negation('one'),
            self::negation('two'),
            self::negation('three'),
        ];

        self::assertEquals(
            [
                ['one', 'two', 'three'],
                true,
            ],
            self::outcome(AndArmSelection::within(
                $arms,
                2,
            )),
        );
    }

    /**
     * @return array{list<string>, bool}
     */
    private static function outcome(AndArmSelection $selection): array
    {
        return [
            array_map(
                static fn(SqlFilterResult $arm): string => $arm->sql,
                $selection->arms,
            ),
            $selection->isComplete,
        ];
    }

    private static function value(string $sql): SqlFilterResult
    {
        return new SqlFilterResult(
            $sql,
            ['v'],
            sidecarCondition: "s.attr_name_lower = 'uid' AND s.value_lower IN (?)",
            valuesOf: 'uid',
        );
    }

    private static function presence(string $sql): SqlFilterResult
    {
        return new SqlFilterResult(
            $sql,
            [],
            sidecarCondition: "s.attr_name_lower = 'cn'",
        );
    }

    private static function composite(
        string $sql,
        int $leaves,
    ): SqlFilterResult {
        return new SqlFilterResult(
            $sql,
            [],
            shape: FilterShape::all(array_fill(
                0,
                $leaves,
                FilterShape::opaque(),
            )),
        );
    }

    private static function negation(string $sql): SqlFilterResult
    {
        return new SqlFilterResult(
            $sql,
            [],
            shape: FilterShape::not(FilterShape::opaque()),
        );
    }
}
