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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Process\Restart;

use FreeDSx\Ldap\Server\System\Clock\ExponentialBackoff;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartPolicy;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartTracker;
use PHPUnit\Framework\TestCase;

final class RestartTrackerTest extends TestCase
{
    private RestartTracker $subject;

    protected function setUp(): void
    {
        $this->subject = new RestartTracker(new RestartPolicy(
            new ExponentialBackoff(
                base: 0.5,
                max: 30.0,
                jitter: 0.0,
            ),
            earlyEndMilliseconds: 60_000,
        ));
    }

    public function test_the_first_start_is_not_a_restart(): void
    {
        $this->subject->started();

        self::assertSame(
            0,
            $this->subject->restarts(),
        );
    }

    public function test_each_start_after_the_first_is_a_restart(): void
    {
        $this->subject->started();
        $this->subject->started();
        $this->subject->started();

        self::assertSame(
            2,
            $this->subject->restarts(),
        );
    }

    public function test_early_ends_in_a_row_double_the_wait(): void
    {
        $delays = [
            $this->subject->ended(10),
            $this->subject->ended(10),
            $this->subject->ended(10),
        ];

        self::assertSame(
            [[0.5, 1.0, 2.0], 3, 2.0],
            [
                $delays,
                $this->subject->earlyEnds(),
                $this->subject->delay(),
            ],
        );
    }

    public function test_an_end_after_a_long_run_starts_the_count_over_with_no_wait(): void
    {
        $this->subject->ended(10);

        self::assertSame(
            [0.0, 0],
            [
                $this->subject->ended(60_000),
                $this->subject->earlyEnds(),
            ],
        );
    }
}
