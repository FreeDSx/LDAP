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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Swoole\Shared;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Shared\RunningWorkers;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;

final class RunningWorkersTest extends TestCase
{
    use RequiresExtensionsTrait;

    private RunningWorkers $subject;

    protected function setUp(): void
    {
        $this->requireSwoole();

        $this->subject = new RunningWorkers(2);
    }

    public function test_each_slot_holds_zero_before_its_worker_starts(): void
    {
        self::assertSame(
            [0, 0],
            $this->subject->slots(),
        );
    }

    public function test_a_started_worker_holds_its_pid(): void
    {
        $this->subject->started(
            1,
            101,
        );

        self::assertSame(
            [0, 101],
            $this->subject->slots(),
        );
    }

    public function test_a_finished_worker_holds_its_negated_pid(): void
    {
        $this->subject->started(
            1,
            101,
        );
        $this->subject->finished(
            1,
            101,
        );

        self::assertSame(
            [0, -101],
            $this->subject->slots(),
        );
        self::assertTrue($this->subject->hasFinished(
            1,
            101,
        ));
    }

    public function test_a_running_worker_has_not_finished(): void
    {
        $this->subject->started(
            1,
            101,
        );

        self::assertFalse($this->subject->hasFinished(
            1,
            101,
        ));
    }

    public function test_a_predecessor_finishing_late_leaves_its_replacement_running(): void
    {
        $this->subject->started(
            1,
            101,
        );
        $this->subject->started(
            1,
            102,
        );
        $this->subject->finished(
            1,
            101,
        );

        self::assertSame(
            [0, 102],
            $this->subject->slots(),
        );
    }

    public function test_a_predecessor_that_finished_does_not_count_for_its_replacement(): void
    {
        $this->subject->started(
            1,
            101,
        );
        $this->subject->finished(
            1,
            101,
        );

        self::assertFalse($this->subject->hasFinished(
            1,
            102,
        ));
    }

    public function test_an_unknown_worker_is_refused(): void
    {
        $this->expectException(RuntimeException::class);

        $this->subject->started(
            2,
            102,
        );
    }

    public function test_the_pool_is_stopping_only_once_marked(): void
    {
        $before = $this->subject->isStopping();

        $this->subject->markStopping();

        self::assertSame(
            [false, true],
            [$before, $this->subject->isStopping()],
        );
    }

    public function test_a_started_pid_is_kept_after_the_worker_finishes(): void
    {
        $notYet = $this->subject->startedPid(1);
        $this->subject->started(
            1,
            101,
        );
        $running = $this->subject->startedPid(1);
        $this->subject->finished(
            1,
            101,
        );

        self::assertSame(
            [null, 101, 101],
            [$notYet, $running, $this->subject->startedPid(1)],
        );
    }
}
