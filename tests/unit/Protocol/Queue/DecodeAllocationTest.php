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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\Queue;

use FreeDSx\Ldap\Protocol\Queue\DecodeAllocation;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\System\Resources\ScriptedProcessHeap;

final class DecodeAllocationTest extends TestCase
{
    public function test_a_request_holds_what_its_build_allocated_apart_from_its_freed_tree_and_the_cut_buffer(): void
    {
        $subject = new DecodeAllocation(new ScriptedProcessHeap([
            10_000,
            13_000,
            11_000,
            9_500,
        ]));

        $subject->treeStarted();
        $subject->treeEnded();
        $subject->buildStarted();

        self::assertSame(
            1_500,
            $subject->allocated(),
        );
    }

    public function test_a_tree_still_alive_once_its_request_is_built_is_counted_with_it(): void
    {
        $subject = new DecodeAllocation(new ScriptedProcessHeap([
            10_000,
            13_000,
            13_000,
            14_500,
        ]));

        $subject->treeStarted();
        $subject->treeEnded();
        $subject->buildStarted();

        self::assertSame(
            4_500,
            $subject->allocated(),
        );
    }

    public function test_nothing_is_read_for_a_request_whose_decode_never_started(): void
    {
        $subject = new DecodeAllocation(new ScriptedProcessHeap([]));

        $subject->treeEnded();
        $subject->buildStarted();

        self::assertSame(
            0,
            $subject->allocated(),
        );
    }

    public function test_a_request_read_while_cycles_were_collected_is_held_at_the_most_it_could(): void
    {
        $heap = new ScriptedProcessHeap([
            10_000,
            13_000,
            11_000,
            12_500,
        ]);
        $subject = new DecodeAllocation($heap);

        $subject->treeStarted();
        $subject->treeEnded();
        $subject->buildStarted();
        $heap->collect();

        self::assertSame(
            PHP_INT_MAX,
            $subject->allocated(),
        );
    }

    public function test_a_request_that_freed_more_than_it_allocated_is_read_as_holding_nothing(): void
    {
        $subject = new DecodeAllocation(new ScriptedProcessHeap([
            10_000,
            11_000,
            11_000,
            8_000,
        ]));

        $subject->treeStarted();
        $subject->treeEnded();
        $subject->buildStarted();

        self::assertSame(
            0,
            $subject->allocated(),
        );
    }

    public function test_a_reading_is_not_reused_for_a_request_that_was_not_read(): void
    {
        $subject = new DecodeAllocation(new ScriptedProcessHeap([
            10_000,
            13_000,
            11_000,
            12_500,
        ]));

        $subject->treeStarted();
        $subject->treeEnded();
        $subject->buildStarted();
        $subject->allocated();

        self::assertSame(
            0,
            $subject->allocated(),
        );
    }
}
