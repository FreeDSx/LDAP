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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Swoole\Process;

use Closure;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Process\WorkerProcesses;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Shared\RunningWorkers;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\CallbackSleeper;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\RecordingProcessControl;

use function round;
use function sprintf;

use const SIGKILL;
use const SIGTERM;

final class WorkerProcessesTest extends TestCase
{
    use RequiresExtensionsTrait;

    private const PIDS = [
        0 => 100,
        1 => 101,
    ];

    private const LATE_PID = 102;

    private const REPLACEMENT_PID = 103;

    private RunningWorkers $runningWorkers;

    private RecordingProcessControl $processes;

    private RecordingLogger $eventLog;

    private int $sleeps;

    private FrozenClock $clock;

    private float $secondsPerSleep = 0.05;

    protected function setUp(): void
    {
        $this->requireSwoole();

        $this->runningWorkers = new RunningWorkers(2);
        foreach (self::PIDS as $workerId => $pid) {
            $this->runningWorkers->started(
                $workerId,
                $pid,
            );
        }
        $this->processes = new RecordingProcessControl();
        $this->eventLog = new RecordingLogger();
        $this->sleeps = 0;
        $this->clock = FrozenClock::fromString('2026-01-01T00:00:00Z');
    }

    public function test_stopping_signals_every_running_worker_to_terminate(): void
    {
        $this->subject($this->finishBoth(...))->stop();

        self::assertSame(
            [[100, SIGTERM], [101, SIGTERM]],
            $this->processes->signals,
        );
    }

    public function test_stopping_returns_once_every_worker_has_finished(): void
    {
        $this->subject($this->finishBoth(...))->stop();

        self::assertSame(
            1,
            $this->sleeps,
        );
    }

    public function test_a_worker_that_already_finished_is_not_signalled(): void
    {
        $this->finishWorker(0);

        $this->subject(function (): void {
            $this->finishWorker(1);
        })->stop();

        self::assertSame(
            [[101, SIGTERM]],
            $this->processes->signals,
        );
    }

    public function test_only_a_worker_still_running_past_the_timeout_is_killed(): void
    {
        $this->subject(function (): void {
            $this->finishWorker(0);
        })->stop();

        self::assertSame(
            [[100, SIGTERM], [101, SIGTERM], [101, SIGKILL]],
            $this->processes->signals,
        );
    }

    public function test_a_killed_worker_is_recorded_as_a_forced_shutdown(): void
    {
        $this->subject(function (): void {
            $this->finishWorker(0);
        })->stop();

        self::assertSame(
            [1],
            $this->eventLog->valuesOf(
                ServerEvent::ShutdownForced,
                'worker_id',
            ),
        );
    }

    public function test_workers_get_the_shutdown_timeout_and_a_grace_before_any_is_killed(): void
    {
        $this->subject(shutdownTimeout: 2)->stop();

        self::assertSame(
            [100, [[100, SIGTERM], [101, SIGTERM], [100, SIGKILL], [101, SIGKILL]]],
            [$this->sleeps, $this->processes->signals],
        );
    }

    public function test_the_kill_deadline_counts_the_time_elapsed_rather_than_the_polls(): void
    {
        $this->secondsPerSleep = 1.0;

        $this->subject(shutdownTimeout: 2)->stop();

        self::assertSame(
            5,
            $this->sleeps,
        );
    }

    public function test_reaping_after_a_stop_reaps_every_stopped_worker_within_the_grace(): void
    {
        $subject = $this->subject(function (): void {
            $this->finishWorker(0);
        });

        $subject->stop();
        $subject->reap();

        self::assertSame(
            [[[100, 101], 3.0]],
            $this->processes->reaps,
        );
    }

    public function test_reaping_leaves_out_a_worker_that_finished_before_the_stop(): void
    {
        $this->finishWorker(0);
        $subject = $this->subject(function (): void {
            $this->finishWorker(1);
        });

        $subject->stop();
        $subject->reap();

        self::assertSame(
            [[[101], 3.0]],
            $this->processes->reaps,
        );
    }

    public function test_reaping_without_a_stop_reaps_nothing(): void
    {
        $this->subject()->reap();

        self::assertSame(
            [],
            $this->processes->reaps,
        );
    }

    public function test_a_worker_recording_its_start_before_the_pool_stops_may_serve(): void
    {
        self::assertTrue($this->subject()->recordStart(0));
    }

    public function test_a_worker_recording_its_start_once_the_pool_is_stopping_is_told_to_stop(): void
    {
        $subject = $this->subject($this->finishBoth(...));
        $subject->stop();

        self::assertFalse($subject->recordStart(0));
    }

    public function test_only_a_previous_process_that_never_recorded_its_finish_was_lost(): void
    {
        $this->startThirdWorkerLate();
        $this->finishWorker(1);
        $subject = $this->subject();

        self::assertSame(
            [true, false, false],
            [
                $subject->previousWasLost(0),
                $subject->previousWasLost(1),
                $subject->previousWasLost(2),
            ],
        );
    }

    public function test_stopping_waits_for_a_worker_that_starts_late_and_does_not_signal_it(): void
    {
        $this->startThirdWorkerLate();

        $this->subject(
            function (): void {
                $this->finishBoth();
                $this->runningWorkers->started(
                    2,
                    self::LATE_PID,
                );
            },
            onSecondSleep: function (): void {
                $this->runningWorkers->finished(
                    2,
                    self::LATE_PID,
                );
            },
        )->stop();

        self::assertSame(
            [2, [[100, SIGTERM], [101, SIGTERM]]],
            [$this->sleeps, $this->processes->signals],
        );
    }

    public function test_a_worker_that_starts_late_and_outlasts_the_deadline_is_killed_and_reaped(): void
    {
        $this->startThirdWorkerLate();
        $subject = $this->subject(function (): void {
            $this->finishBoth();
            $this->runningWorkers->started(
                2,
                self::LATE_PID,
            );
        });

        $subject->stop();
        $subject->reap();

        self::assertSame(
            [
                [[100, SIGTERM], [101, SIGTERM], [self::LATE_PID, SIGKILL]],
                [[[100, 101, self::LATE_PID], 3.0]],
            ],
            [$this->processes->signals, $this->processes->reaps],
        );
    }

    public function test_a_worker_that_never_starts_is_waited_for_only_until_the_deadline(): void
    {
        $this->startThirdWorkerLate();

        $this->subject($this->finishBoth(...))->stop();

        self::assertSame(
            [60, [[100, SIGTERM], [101, SIGTERM]]],
            [$this->sleeps, $this->processes->signals],
        );
    }

    public function test_stopping_follows_a_worker_that_ended_abruptly_to_its_replacement(): void
    {
        $this->subject(
            function (): void {
                $this->finishWorker(1);
                $this->runningWorkers->started(
                    0,
                    self::REPLACEMENT_PID,
                );
            },
            onSecondSleep: function (): void {
                $this->runningWorkers->finished(
                    0,
                    self::REPLACEMENT_PID,
                );
            },
        )->stop();

        self::assertSame(
            [2, [[100, SIGTERM], [101, SIGTERM]], []],
            [
                $this->sleeps,
                $this->processes->signals,
                $this->eventLog->valuesOf(
                    ServerEvent::ShutdownForced,
                    'worker_id',
                ),
            ],
        );
    }

    public function test_a_replacement_outlasting_the_deadline_is_killed_and_reaped_in_place_of_its_predecessor(): void
    {
        $subject = $this->subject(function (): void {
            $this->finishWorker(1);
            $this->runningWorkers->started(
                0,
                self::REPLACEMENT_PID,
            );
        });

        $subject->stop();
        $subject->reap();

        self::assertSame(
            [
                [[100, SIGTERM], [101, SIGTERM], [self::REPLACEMENT_PID, SIGKILL]],
                [[[self::REPLACEMENT_PID, 101], 3.0]],
            ],
            [$this->processes->signals, $this->processes->reaps],
        );
    }

    public function test_a_worker_that_ends_abruptly_while_the_pool_stops_is_neither_waited_for_nor_killed(): void
    {
        $this->subject($this->endTheFirstAbruptlyAndFinishTheSecond(...))->stop();

        self::assertSame(
            [1, [[100, SIGTERM], [101, SIGTERM]], []],
            [
                $this->sleeps,
                $this->processes->signals,
                $this->eventLog->valuesOf(
                    ServerEvent::ShutdownForced,
                    'worker_id',
                ),
            ],
        );
    }

    public function test_a_worker_that_ends_abruptly_while_the_pool_stops_is_still_reaped(): void
    {
        $subject = $this->subject($this->endTheFirstAbruptlyAndFinishTheSecond(...));

        $subject->stop();
        $subject->reap();

        self::assertSame(
            [[[100, 101], 3.0]],
            $this->processes->reaps,
        );
    }

    private function endTheFirstAbruptlyAndFinishTheSecond(): void
    {
        $this->processes->zombies[] = self::PIDS[0];
        $this->finishWorker(1);
    }

    /**
     * A pool of three, the third yet to record its pid when the stop begins.
     */
    private function startThirdWorkerLate(): void
    {
        $this->runningWorkers = new RunningWorkers(3);
        foreach (self::PIDS as $workerId => $pid) {
            $this->runningWorkers->started(
                $workerId,
                $pid,
            );
        }
    }

    private function finishBoth(): void
    {
        $this->finishWorker(0);
        $this->finishWorker(1);
    }

    private function finishWorker(int $workerId): void
    {
        $this->runningWorkers->finished(
            $workerId,
            self::PIDS[$workerId],
        );
    }

    /**
     * @param ?Closure(): void $onFirstSleep
     * @param ?Closure(): void $onSecondSleep
     */
    private function subject(
        ?Closure $onFirstSleep = null,
        int $shutdownTimeout = 0,
        ?Closure $onSecondSleep = null,
    ): WorkerProcesses {
        return new WorkerProcesses(
            $this->runningWorkers,
            $this->processes,
            new CallbackSleeper(
                function () use ($onFirstSleep, $onSecondSleep): void {
                    $this->clock->setTo($this->clock->now()->modify(sprintf(
                        '+%d usec',
                        (int) round($this->secondsPerSleep * 1_000_000),
                    )));
                    $this->sleeps++;
                    if ($this->sleeps === 1 && $onFirstSleep !== null) {
                        $onFirstSleep();
                    }
                    if ($this->sleeps === 2 && $onSecondSleep !== null) {
                        $onSecondSleep();
                    }
                },
                maxTicks: 1000,
            ),
            $this->clock,
            $shutdownTimeout,
            new EventLogger(
                $this->eventLog,
                EventLogPolicy::default(),
            ),
        );
    }
}
