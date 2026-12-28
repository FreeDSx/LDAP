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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Resources;

use DateTimeImmutable;
use DateTimeZone;
use FreeDSx\Ldap\Server\System\Resources\SpareMemory;
use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;

final class SpareMemoryTest extends TestCase
{
    private const SMALL_STACK = 262_144;

    private SystemResources&MockObject $resources;

    private SpareMemory $subject;

    private FrozenClock $clock;

    private bool $isLimitReached = false;

    /**
     * @var list<int>
     */
    private array $unusedAsked = [];

    protected function setUp(): void
    {
        $this->resources = $this->createMock(SystemResources::class);
        $this->resources
            ->method('hasUnusedMemory')
            ->willReturnCallback(function (int $bytes): bool {
                $this->unusedAsked[] = $bytes;

                return !$this->isLimitReached;
            });
        $this->clock = FrozenClock::fromString('2026-01-01 00:00:00.500000');
        $this->subject = new SpareMemory(
            $this->resources,
            self::SMALL_STACK,
            $this->clock,
        );
    }

    #[TestWith([262_144, 2])]
    #[TestWith([1_048_576, 8])]
    #[TestWith([1_073_741_824, 32])]
    public function test_it_checks_more_often_the_larger_the_stacks_are(
        int $stackSize,
        int $checks,
    ): void {
        $this->resources
            ->expects(self::exactly($checks))
            ->method('canAllocate')
            ->with(16_777_216)
            ->willReturn(true);
        $subject = new SpareMemory(
            $this->resources,
            $stackSize,
            $this->clock,
        );

        for ($i = 0; $i < 32; $i++) {
            self::assertTrue($subject->hasRoomForTask());
        }
    }

    #[TestWith(['2026-01-01 00:00:00.509999', true])]
    #[TestWith(['2026-01-01 00:00:00.510000', false])]
    #[TestWith(['2025-12-31 23:59:59.500000', false])]
    public function test_it_checks_again_once_running_tasks_may_have_used_the_memory(
        string $later,
        bool $hasRoom,
    ): void {
        $this->resources
            ->method('canAllocate')
            ->willReturn(
                true,
                false,
            );
        $this->subject->hasRoomForTask();
        $this->clock->setTo(new DateTimeImmutable(
            $later,
            new DateTimeZone('UTC'),
        ));

        self::assertSame(
            $hasRoom,
            $this->subject->hasRoomForTask(),
        );
    }

    public function test_it_checks_every_task_until_there_is_enough_memory_again(): void
    {
        $this->resources
            ->expects(self::exactly(3))
            ->method('canAllocate')
            ->willReturn(
                false,
                false,
                true,
            );

        self::assertSame(
            [false, false, true, true],
            [
                $this->subject->hasRoomForTask(),
                $this->subject->hasRoomForTask(),
                $this->subject->hasRoomForTask(),
                $this->subject->hasRoomForTask(),
            ],
        );
    }

    public function test_there_is_no_room_once_the_memory_limit_is_nearly_reached(): void
    {
        $this->isLimitReached = true;
        $this->resources
            ->method('canAllocate')
            ->willReturn(true);

        self::assertFalse($this->subject->hasRoomForTask());
    }

    #[TestWith([1_000_000_000, 258_388_608])]
    #[TestWith([100_000_000, 33_388_608])]
    #[TestWith([10_000_000, 5_000_000])]
    public function test_it_leaves_more_the_larger_the_memory_limit_is_but_never_over_half(
        int $headroom,
        int $unused,
    ): void {
        $this->resources
            ->method('memoryHeadroom')
            ->willReturn($headroom);

        $this->subject->hasRoomForTask();

        self::assertSame(
            [$unused],
            $this->unusedAsked,
        );
    }

    public function test_the_tasks_that_end_a_server_may_leave_less_and_are_all_checked(): void
    {
        $asked = [];
        $this->resources
            ->method('memoryHeadroom')
            ->willReturn(100_000_000);
        $this->resources
            ->method('canAllocate')
            ->willReturnCallback(static function (int $bytes) use (&$asked): bool {
                $asked[] = $bytes;

                return true;
            });

        $this->subject->hasRoomForTask();
        $this->subject->useReserve();
        $this->subject->hasRoomForTask();
        $this->subject->hasRoomForTask();

        self::assertSame(
            [
                [16_777_216, 8_388_608, 8_388_608],
                [33_388_608, 16_694_304, 16_694_304],
            ],
            [
                $asked,
                $this->unusedAsked,
            ],
        );
    }
}
