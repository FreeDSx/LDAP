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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool;

use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\PooledProcessInterface;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\ProcessSlot;
use FreeDSx\Ldap\Server\System\Clock\ExponentialBackoff;
use FreeDSx\Ldap\Server\System\Process\Child\ChildProcess;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartPolicy;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartTracker;
use PHPUnit\Framework\TestCase;

final class ProcessSlotTest extends TestCase
{
    private ProcessSlot $subject;

    protected function setUp(): void
    {
        $this->subject = new ProcessSlot(
            0,
            $this->createMock(PooledProcessInterface::class),
            new RestartTracker(new RestartPolicy(
                new ExponentialBackoff(
                    base: 0.5,
                    max: 30.0,
                    jitter: 0.0,
                ),
                earlyEndMilliseconds: 10_000,
            )),
        );
    }

    public function test_a_process_is_due_until_one_runs(): void
    {
        $isDueBefore = $this->subject->isDue(100.0);
        $this->subject->started(
            new ChildProcess(1234),
            100.0,
        );

        self::assertSame(
            [true, false],
            [$isDueBefore, $this->subject->isDue(200.0)],
        );
    }

    public function test_a_process_that_ended_early_is_replaced_after_a_wait_that_a_reload_skips(): void
    {
        $this->subject->started(
            new ChildProcess(1234),
            100.0,
        );
        $this->subject->ended(
            101.0,
            wasLost: true,
        );
        $isDueWithinTheWait = $this->subject->isDue(101.4);
        $isDueAfterTheWait = $this->subject->isDue(101.5);
        $this->subject->skipDelay();

        self::assertSame(
            [false, true, true],
            [
                $isDueWithinTheWait,
                $isDueAfterTheWait,
                $this->subject->isDue(101.0),
            ],
        );
    }

    public function test_a_process_that_could_not_start_is_tried_again_after_a_wait(): void
    {
        $this->subject->notStarted(100.0);

        self::assertSame(
            [false, true],
            [$this->subject->isDue(100.4), $this->subject->isDue(100.5)],
        );
    }

    public function test_a_process_that_ended_after_a_long_run_is_replaced_at_once(): void
    {
        $this->subject->started(
            new ChildProcess(1234),
            100.0,
        );
        $this->subject->ended(
            111.0,
            wasLost: true,
        );

        self::assertTrue($this->subject->isDue(111.0));
    }
}
