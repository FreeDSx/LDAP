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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Clock\Sleeper;

use FreeDSx\Ldap\Server\System\Clock\Sleeper\BlockingStoppableSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;

final class BlockingStoppableSleeperTest extends TestCase
{
    public function test_a_sleep_is_taken_in_quarter_second_slices(): void
    {
        $slices = new RecordingSleeper();

        (new BlockingStoppableSleeper($slices))->sleep(1.0);

        self::assertSame(
            [0.25, 0.25, 0.25, 0.25],
            $slices->durations,
        );
    }

    public function test_a_stop_during_a_sleep_ends_it_after_the_current_slice(): void
    {
        $slices = 0;
        $inner = $this->createMock(SleeperInterface::class);
        $subject = new BlockingStoppableSleeper($inner);
        $inner->method('sleep')
            ->willReturnCallback(function () use (&$slices, $subject): void {
                if (++$slices === 2) {
                    $subject->stop();
                }
            });

        $subject->sleep(5.0);

        self::assertSame(
            2,
            $slices,
        );
    }

    public function test_a_stopped_sleeper_does_not_sleep(): void
    {
        $slices = new RecordingSleeper();
        $subject = new BlockingStoppableSleeper($slices);

        $subject->stop();
        $subject->sleep(5.0);

        self::assertSame(
            [],
            $slices->durations,
        );
    }
}
