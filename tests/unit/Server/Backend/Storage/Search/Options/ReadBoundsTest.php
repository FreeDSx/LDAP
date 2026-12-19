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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Search\Options;

use FreeDSx\Ldap\Server\Backend\Storage\Exception\OperationSignalledException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\TimeLimitExceededException;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageSlice;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ReadBounds;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Storage\ScriptedOperationSignal;

final class ReadBoundsTest extends TestCase
{
    public function test_a_read_with_no_deadline_and_no_signal_never_checks_the_clock(): void
    {
        self::assertSame(
            INF,
            (new ReadBounds())->nextCheckAt(),
        );
    }

    public function test_a_read_next_checks_at_the_earlier_of_its_deadline_and_its_signal(): void
    {
        self::assertSame(
            0.0,
            (new ReadBounds(
                deadline: 50.0,
                signal: new ScriptedOperationSignal(),
            ))->nextCheckAt(),
        );
        self::assertSame(
            50.0,
            (new ReadBounds(deadline: 50.0))->nextCheckAt(),
        );
    }

    public function test_a_check_past_the_deadline_stops_the_read_for_time(): void
    {
        $this->expectException(TimeLimitExceededException::class);

        (new ReadBounds(deadline: 50.0))->check(60.0);
    }

    public function test_a_check_before_the_deadline_says_when_to_look_again(): void
    {
        self::assertSame(
            50.0,
            (new ReadBounds(deadline: 50.0))->check(40.0),
        );
    }

    public function test_a_signal_due_with_an_expired_deadline_stops_the_read_for_the_signal(): void
    {
        $this->expectException(OperationSignalledException::class);

        (new ReadBounds(
            deadline: 50.0,
            signal: new ScriptedOperationSignal(),
        ))->check(60.0);
    }

    public function test_without_a_slice_the_read_is_unbounded_and_starts_from_the_beginning(): void
    {
        $subject = new ReadBounds();

        self::assertNull($subject->limit());
        self::assertNull($subject->resumeAfter());
    }

    public function test_a_slice_bounds_the_read_and_names_where_it_resumes(): void
    {
        $cursor = PageCursor::afterEntry(12);
        $subject = new ReadBounds(slice: new PageSlice(
            limit: 5,
            after: $cursor,
        ));

        self::assertSame(
            5,
            $subject->limit(),
        );
        self::assertSame(
            $cursor,
            $subject->resumeAfter(),
        );
    }

    public function test_a_size_hint_leaves_room_for_overflow_without_bounding_the_read(): void
    {
        $bounds = new ReadBounds(sizeHint: 5);

        self::assertSame(
            6,
            $bounds->firstBatchSize(1000),
        );
        self::assertNull($bounds->limit());
        self::assertNull($bounds->rowsToRead());
    }

    public function test_a_size_hint_neither_expands_a_batch_nor_resizes_a_slice(): void
    {
        $page = new ReadBounds(
            slice: new PageSlice(20),
            sizeHint: 3,
        );

        self::assertSame(
            [1000, 1000, 21],
            [
                (new ReadBounds())->firstBatchSize(1000),
                (new ReadBounds(sizeHint: PHP_INT_MAX))->firstBatchSize(1000),
                $page->firstBatchSize(21),
            ],
        );
    }

    public function test_a_lookthrough_limit_is_known_to_be_passed_one_candidate_past_it(): void
    {
        self::assertSame(
            [null, 6],
            [
                (new ReadBounds())->lookthroughCeiling(),
                (new ReadBounds(lookthroughLimit: 5))->lookthroughCeiling(),
            ],
        );
    }

    #[DataProvider('rowsToRead')]
    public function test_a_read_takes_one_row_past_its_slice_and_no_more_than_its_lookthrough_allows(
        ReadBounds $bounds,
        ?int $rows,
    ): void {
        self::assertSame(
            $rows,
            $bounds->rowsToRead(),
        );
    }

    /**
     * @return array<string, array{ReadBounds, ?int}>
     */
    public static function rowsToRead(): array
    {
        return [
            'no bounds' => [
                new ReadBounds(),
                null,
            ],
            'a lookthrough limit alone' => [
                new ReadBounds(lookthroughLimit: 5),
                6,
            ],
            'a slice alone' => [
                new ReadBounds(slice: new PageSlice(3)),
                4,
            ],
            'a lookthrough limit below the slice' => [
                new ReadBounds(
                    lookthroughLimit: 2,
                    slice: new PageSlice(10),
                ),
                3,
            ],
            'a slice below the lookthrough limit' => [
                new ReadBounds(
                    lookthroughLimit: 10,
                    slice: new PageSlice(2),
                ),
                3,
            ],
        ];
    }
}
