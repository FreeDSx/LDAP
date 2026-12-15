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
use PHPUnit\Framework\TestCase;

final class RestartPolicyTest extends TestCase
{
    private RestartPolicy $subject;

    protected function setUp(): void
    {
        $this->subject = new RestartPolicy(
            new ExponentialBackoff(
                base: 0.5,
                max: 2.0,
                jitter: 0.0,
            ),
            earlyEndMilliseconds: 60_000,
        );
    }

    public function test_an_end_within_the_window_adds_to_the_early_ends_in_a_row(): void
    {
        self::assertSame(
            3,
            $this->subject->earlyEndsAfter(
                2,
                59_999,
            ),
        );
    }

    public function test_an_end_after_the_window_starts_the_early_ends_over(): void
    {
        self::assertSame(
            0,
            $this->subject->earlyEndsAfter(
                5,
                60_000,
            ),
        );
    }

    public function test_the_delay_doubles_with_each_early_end_up_to_the_ceiling(): void
    {
        self::assertSame(
            [0.0, 0.5, 1.0, 2.0, 2.0],
            [
                $this->subject->delayFor(0),
                $this->subject->delayFor(1),
                $this->subject->delayFor(2),
                $this->subject->delayFor(3),
                $this->subject->delayFor(4),
            ],
        );
    }
}
