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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterShape;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterShapeKind;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\LeafRows;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SidecarLeaf;
use PHPUnit\Framework\TestCase;

final class FilterShapeTest extends TestCase
{
    private SidecarLeaf $leaf;

    private FilterShape $linked;

    protected function setUp(): void
    {
        $this->leaf = new SidecarLeaf(
            "s.attr_name_lower = 'cn' AND s.value_lower = ?",
            ['smith'],
        );
        $this->linked = FilterShape::counted(new LeafRows(
            "SELECT 1 FROM entry_attribute_links l WHERE l.attr_name_lower = 'member'",
            [],
        ));
    }

    public function test_a_sidecar_leaf_within_a_context_counts_its_rows_there_and_keeps_its_driver(): void
    {
        $shape = FilterShape::sidecar($this->leaf)->withinContext(7);

        self::assertEquals(
            [
                $this->leaf->rows(7),
                $this->leaf,
            ],
            [
                $shape->rows,
                $shape->driver,
            ],
        );
    }

    public function test_a_shape_without_a_sidecar_driver_is_unchanged_within_a_context(): void
    {
        $shapes = [
            $this->linked,
            FilterShape::opaque(),
            FilterShape::check(),
            FilterShape::nothing(),
        ];

        self::assertSame(
            $shapes,
            array_map(
                static fn(FilterShape $shape): FilterShape => $shape->withinContext(7),
                $shapes,
            ),
        );
    }

    public function test_a_composite_within_a_context_scopes_the_sidecar_leaves_of_its_parts(): void
    {
        $shape = FilterShape::any([
            FilterShape::not(FilterShape::sidecar($this->leaf)),
            $this->linked,
        ])->withinContext(7);

        self::assertEquals(
            [
                FilterShapeKind::Any,
                FilterShapeKind::Not,
                $this->leaf->rows(7),
                $this->linked,
            ],
            [
                $shape->kind,
                $shape->parts[0]->kind,
                $shape->parts[0]->parts[0]->rows,
                $shape->parts[1],
            ],
        );
    }

    public function test_an_and_of_positive_leaves_tests_one_leaf_per_entry(): void
    {
        $shape = FilterShape::all([
            FilterShape::sidecar($this->leaf),
            $this->linked,
            FilterShape::check(),
        ]);

        self::assertSame(
            1,
            $shape->testsPerEntry(),
        );
    }

    public function test_each_leaf_under_a_not_or_an_or_adds_a_test_but_a_part_matching_nothing_does_not(): void
    {
        $shape = FilterShape::all([
            FilterShape::sidecar($this->leaf),
            FilterShape::not($this->linked),
            FilterShape::any([
                FilterShape::check(),
                FilterShape::all([
                    FilterShape::opaque(),
                    FilterShape::opaque(),
                ]),
                FilterShape::nothing(),
            ]),
        ]);

        self::assertSame(
            5,
            $shape->testsPerEntry(),
        );
    }

    public function test_the_leaf_count_counts_every_leaf_at_any_depth_but_a_part_matching_nothing(): void
    {
        $shape = FilterShape::all([
            FilterShape::sidecar($this->leaf),
            FilterShape::not($this->linked),
            FilterShape::any([
                FilterShape::check(),
                FilterShape::all([
                    FilterShape::opaque(),
                    FilterShape::opaque(),
                ]),
                FilterShape::nothing(),
            ]),
        ]);

        self::assertSame(
            5,
            $shape->leafCount(),
        );
    }

    public function test_a_shape_reads_whole_sets_when_any_leaf_in_it_does(): void
    {
        $sidecar = FilterShape::sidecar($this->leaf);
        $none = [
            FilterShape::opaque(),
            FilterShape::check(),
            FilterShape::nothing(),
        ];

        self::assertSame(
            [true, true, true, true, true, false],
            array_map(
                static fn(FilterShape $shape): bool => $shape->readsWholeSets(),
                [
                    $sidecar,
                    $this->linked,
                    FilterShape::uncounted(),
                    $sidecar->withinContext(7),
                    FilterShape::all([
                        ...$none,
                        FilterShape::not($sidecar),
                    ]),
                    FilterShape::any($none),
                ],
            ),
        );
    }

    public function test_an_equality_on_a_type_with_sidecar_and_linked_targets_counts_a_leaf_for_each(): void
    {
        $shape = FilterShape::any([
            FilterShape::sidecar($this->leaf),
            $this->linked,
            $this->linked,
        ]);

        self::assertSame(
            3,
            $shape->leafCount(),
        );
    }
}
