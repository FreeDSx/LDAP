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

use Fiber;
use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\EventLoopSleeper;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;

final class EventLoopSleeperTest extends TestCase
{
    private EventLoopTaskSpawner $tasks;

    private RecordingSleeper $outsideTasks;

    private EventLoopSleeper $subject;

    protected function setUp(): void
    {
        $loop = EventLoop::create();
        $this->tasks = new EventLoopTaskSpawner($loop);
        $this->outsideTasks = new RecordingSleeper();
        $this->subject = new EventLoopSleeper(
            $loop,
            $this->tasks,
            $this->outsideTasks,
        );
    }

    public function test_another_task_runs_while_one_sleeps(): void
    {
        $log = new CallLog();

        $this->tasks->runLoop(function () use ($log): void {
            $this->tasks->spawn(static fn() => $log->record('other task'));
            $this->subject->sleep(0.001);
            $log->record('sleeping task');
        });

        self::assertSame(
            [['other task', 'sleeping task'], []],
            [$log->entries, $this->outsideTasks->durations],
        );
    }

    public function test_it_sleeps_without_the_loop_outside_of_its_tasks(): void
    {
        $this->subject->sleep(0.25);

        self::assertSame(
            [0.25],
            $this->outsideTasks->durations,
        );
    }

    public function test_it_sleeps_without_the_loop_in_a_fiber_of_another_library(): void
    {
        $fiber = new Fiber(fn() => $this->subject->sleep(0.25));

        $fiber->start();

        self::assertSame(
            [0.25],
            $this->outsideTasks->durations,
        );
    }

    public function test_no_time_to_sleep_lets_no_other_task_run(): void
    {
        $log = new CallLog();

        $this->tasks->runLoop(function () use ($log): void {
            $this->tasks->spawn(static fn() => $log->record('other task'));
            $this->subject->sleep(0.0);
            $log->record('sleeping task');
        });

        self::assertSame(
            ['sleeping task', 'other task'],
            $log->entries,
        );
    }

    public function test_another_task_runs_when_one_yields(): void
    {
        $log = new CallLog();

        $this->tasks->runLoop(function () use ($log): void {
            $this->tasks->spawn(static fn() => $log->record('other task'));
            $this->subject->yield();
            $log->record('yielding task');
        });

        self::assertSame(
            ['other task', 'yielding task'],
            $log->entries,
        );
    }

    public function test_there_is_nothing_to_yield_to_outside_of_a_task(): void
    {
        $this->subject->yield();

        self::assertSame(
            [],
            $this->outsideTasks->durations,
        );
    }
}
