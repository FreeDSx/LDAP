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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl;

use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Metrics\Observation\JournalObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\TaskState;
use FreeDSx\Ldap\Server\Metrics\Recorder\MetricKey;
use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsDelta;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsRollupCoordinator;
use FreeDSx\Ldap\Server\Metrics\Snapshot\TaskMetrics;
use FreeDSx\Ldap\Server\System\Clock\ExponentialBackoff;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedTask;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\LongLivedTaskRunner;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\TaskProcesses;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\TaskLifecycle;
use FreeDSx\Ldap\Server\System\Process\Child\ChildExit;
use FreeDSx\Ldap\Server\System\Process\Child\ChildReporter;
use FreeDSx\Ldap\Server\System\Process\Child\ChildReporterFactoryInterface;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartPolicy;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\Metrics\StoredMetrics;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\BackgroundTask\CallbackRunnable;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\Child\ScriptedChildReporters;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\Child\UnforkedChildForker;

use function round;
use function sprintf;

use const SIGKILL;

final class LongLivedTaskRunnerTest extends TestCase
{
    use RequiresExtensionsTrait;

    private StoredMetricsRecorder $recorder;

    private MetricsRollupCoordinator $rollup;

    private RecordingLogger $eventLog;

    private TaskLifecycle $lifecycle;

    private FrozenClock $clock;

    private UnforkedChildForker $forker;

    private LongLivedTaskRunner $subject;

    protected function setUp(): void
    {
        $this->requirePcntl();
        $this->requirePosix();

        $metrics = new StoredMetrics();
        $this->recorder = $metrics->recorder;
        $this->rollup = $metrics->rollup();
        $this->eventLog = new RecordingLogger();
        $this->lifecycle = new TaskLifecycle(
            new EventLogger(
                $this->eventLog,
                EventLogPolicy::default(),
            ),
            $this->recorder,
        );
        $this->clock = FrozenClock::fromString('2026-01-01T00:00:00Z');
        $this->forker = new UnforkedChildForker();
        $this->subject = $this->runnerWith($this->processesWith($this->forker));
    }

    public function test_a_long_lived_tasks_last_metrics_are_counted_once_its_child_exits(): void
    {
        $this->subject->start();
        $this->subject->tick();

        self::assertSame(
            1,
            $this->recorder->snapshot()->journal->pruneSuccesses,
        );
    }

    public function test_a_started_task_is_logged_and_shown_running(): void
    {
        $this->subject->start();

        self::assertSame(
            ['replica-sync'],
            $this->eventLog->valuesOf(
                ServerEvent::TaskStarted,
                EventContext::TASK,
            ),
        );
        self::assertEquals(
            ['replica-sync' => new TaskMetrics(TaskState::Running)],
            $this->recorder->snapshot()->tasks,
        );
    }

    public function test_a_task_whose_process_exited_is_logged_with_its_exit_code_and_shown_failed(): void
    {
        $runner = $this->runnerEndingWith(new ChildExit(exitCode: 0));

        $runner->start();
        $runner->tick();
        $task = $this->recorder->snapshot()->tasks['replica-sync'] ?? null;

        self::assertSame(
            [['exited'], [0]],
            [
                $this->eventLog->valuesOf(
                    ServerEvent::TaskFailed,
                    EventContext::REASON,
                ),
                $this->eventLog->valuesOf(
                    ServerEvent::TaskFailed,
                    EventContext::EXIT_CODE,
                ),
            ],
        );
        self::assertSame(
            [TaskState::Failed, 1],
            [
                $task?->state,
                $task?->failures,
            ],
        );
    }

    public function test_a_task_whose_process_was_already_reaped_is_logged_as_exited_without_an_exit_code(): void
    {
        $this->subject->start();
        $this->subject->tick();

        self::assertSame(
            [['exited'], [null]],
            [
                $this->eventLog->valuesOf(
                    ServerEvent::TaskFailed,
                    EventContext::REASON,
                ),
                $this->eventLog->valuesOf(
                    ServerEvent::TaskFailed,
                    EventContext::EXIT_CODE,
                ),
            ],
        );
    }

    public function test_a_task_whose_process_was_killed_is_logged_with_the_signal(): void
    {
        $runner = $this->runnerEndingWith(new ChildExit(signal: SIGKILL));

        $runner->start();
        $runner->tick();

        self::assertSame(
            [['killed'], [SIGKILL]],
            [
                $this->eventLog->valuesOf(
                    ServerEvent::TaskFailed,
                    EventContext::REASON,
                ),
                $this->eventLog->valuesOf(
                    ServerEvent::TaskFailed,
                    EventContext::SIGNAL,
                ),
            ],
        );
    }

    public function test_a_failure_the_task_logged_itself_is_counted_without_being_logged_again(): void
    {
        $runner = $this->runnerEndingWith(new ChildExit(exitCode: TaskProcesses::REPORTED_FAILURE_EXIT_CODE));

        $runner->start();
        $runner->tick();

        self::assertSame(
            [[], 1],
            [
                $this->eventLog->valuesOf(
                    ServerEvent::TaskFailed,
                    EventContext::REASON,
                ),
                $this->recorder->snapshot()->tasks['replica-sync']->failures ?? null,
            ],
        );
    }

    public function test_a_task_that_could_not_be_forked_is_logged_and_shown_failed(): void
    {
        $runner = $this->runnerWith($this->processesWith(new UnforkedChildForker(failingStarts: 1)));

        $runner->start();
        $task = $this->recorder->snapshot()->tasks['replica-sync'] ?? null;

        self::assertSame(
            [[], ['not_started'], TaskState::Failed, 1],
            [
                $this->eventLog->valuesOf(
                    ServerEvent::TaskStarted,
                    EventContext::TASK,
                ),
                $this->eventLog->valuesOf(
                    ServerEvent::TaskFailed,
                    EventContext::REASON,
                ),
                $task?->state,
                $task?->failures,
            ],
        );
    }

    public function test_a_task_that_ended_is_started_again_only_once_its_delay_has_passed(): void
    {
        $this->subject->start();
        $this->subject->tick();

        $this->advance(0.4);
        $this->subject->tick();
        $startsBeforeTheDelay = $this->forker->starts;
        $this->advance(0.1);
        $this->subject->tick();

        self::assertSame(
            [1, 2],
            [
                $startsBeforeTheDelay,
                $this->forker->starts,
            ],
        );
    }

    public function test_a_restart_is_logged_with_its_count_failures_in_a_row_and_delay(): void
    {
        $this->subject->start();
        $this->failAndRestart();

        self::assertSame(
            [[1], [1], [0.5]],
            [
                $this->eventLog->valuesOf(
                    ServerEvent::TaskRestarted,
                    EventContext::RESTARTS,
                ),
                $this->eventLog->valuesOf(
                    ServerEvent::TaskRestarted,
                    EventContext::CONSECUTIVE_FAILURES,
                ),
                $this->eventLog->valuesOf(
                    ServerEvent::TaskRestarted,
                    EventContext::BACKOFF_SECONDS,
                ),
            ],
        );
    }

    public function test_the_delay_doubles_with_each_end_soon_after_a_start(): void
    {
        $this->subject->start();
        $this->failAndRestart();
        $this->failAndRestart();

        self::assertSame(
            [0.5, 1.0],
            $this->eventLog->valuesOf(
                ServerEvent::TaskRestarted,
                EventContext::BACKOFF_SECONDS,
            ),
        );
    }

    public function test_a_task_that_ran_a_healthy_while_before_it_ended_is_started_again_at_once(): void
    {
        $this->subject->start();
        $this->advance(60.0);
        $this->subject->tick();

        $this->subject->tick();

        self::assertSame(
            [2, [0.0]],
            [
                $this->forker->starts,
                $this->eventLog->valuesOf(
                    ServerEvent::TaskRestarted,
                    EventContext::BACKOFF_SECONDS,
                ),
            ],
        );
    }

    public function test_a_restarted_task_is_shown_running_with_its_restart_counted(): void
    {
        $this->subject->start();
        $this->failAndRestart();
        $task = $this->recorder->snapshot()->tasks['replica-sync'] ?? null;

        self::assertSame(
            [TaskState::Running, 1, 1],
            [
                $task?->state,
                $task?->failures,
                $task?->restarts,
            ],
        );
    }

    public function test_a_task_that_could_not_be_forked_is_started_again_once_its_delay_has_passed(): void
    {
        $forker = new UnforkedChildForker(failingStarts: 1);
        $runner = $this->runnerWith($this->processesWith($forker));

        $runner->start();
        $this->advance(0.5);
        $runner->tick();

        self::assertSame(
            [1, [], ['replica-sync']],
            [
                $forker->starts,
                $this->eventLog->valuesOf(
                    ServerEvent::TaskStarted,
                    EventContext::TASK,
                ),
                $this->eventLog->valuesOf(
                    ServerEvent::TaskRestarted,
                    EventContext::TASK,
                ),
            ],
        );
    }

    public function test_a_stop_reports_each_running_task_stopped_and_hands_back_its_process(): void
    {
        $this->subject->start();

        $children = $this->subject->stop();

        self::assertSame(
            [1, ['replica-sync'], TaskState::Stopped],
            [
                count($children),
                $this->eventLog->valuesOf(
                    ServerEvent::TaskStopped,
                    EventContext::TASK,
                ),
                $this->recorder->snapshot()->tasks['replica-sync']->state ?? null,
            ],
        );
    }

    public function test_a_stop_reports_a_task_waiting_to_start_again_stopped_without_a_process(): void
    {
        $this->subject->start();
        $this->subject->tick();

        $children = $this->subject->stop();

        self::assertSame(
            [[], ['replica-sync'], TaskState::Stopped],
            [
                $children,
                $this->eventLog->valuesOf(
                    ServerEvent::TaskStopped,
                    EventContext::TASK,
                ),
                $this->recorder->snapshot()->tasks['replica-sync']->state ?? null,
            ],
        );
    }

    public function test_a_stop_cancels_a_pending_restart(): void
    {
        $this->subject->start();
        $this->subject->tick();

        $this->subject->stop();
        $this->advance(30.0);
        $this->subject->tick();

        self::assertSame(
            1,
            $this->forker->starts,
        );
    }

    public function test_a_stop_before_the_start_starts_no_task(): void
    {
        $this->subject->stop();

        $this->subject->start();

        self::assertSame(
            0,
            $this->forker->starts,
        );
    }

    public function test_a_stop_handled_while_an_exited_tasks_last_metrics_are_read_keeps_its_failure(): void
    {
        $reporter = $this->createStub(ChildReporter::class);
        $reporter
            ->method('release')
            ->willReturnCallback(function (): void {
                $this->subject->stop();
            });
        $reporters = $this->createStub(ChildReporterFactoryInterface::class);
        $reporters
            ->method('openChildReporter')
            ->willReturn($reporter);
        $this->subject = $this->runnerWith(new TaskProcesses(
            childForker: new UnforkedChildForker(),
            reporters: $reporters,
        ));

        $this->subject->start();
        $this->subject->tick();

        self::assertSame(
            [
                ServerEvent::TaskStarted->value,
                ServerEvent::TaskFailed->value,
                ServerEvent::TaskStopped->value,
            ],
            $this->eventLog->events(),
        );
    }

    private function failAndRestart(): void
    {
        $this->subject->tick();
        $this->advance(30.0);
        $this->subject->tick();
    }

    private function advance(float $seconds): void
    {
        $this->clock->setTo($this->clock->now()->modify(sprintf(
            '+%d milliseconds',
            (int) round($seconds * 1000),
        )));
    }

    private function runnerEndingWith(ChildExit $exit): LongLivedTaskRunner
    {
        $processes = $this->getMockBuilder(TaskProcesses::class)
            ->setConstructorArgs([new UnforkedChildForker()])
            ->onlyMethods(['exitOf'])
            ->getMock();
        $processes
            ->method('exitOf')
            ->willReturn($exit);

        return $this->runnerWith($processes);
    }

    private function processesWith(UnforkedChildForker $forker): TaskProcesses
    {
        return new TaskProcesses(
            childForker: $forker,
            reporters: new ScriptedChildReporters(
                $this->rollup,
                new MetricsDelta([MetricKey::journal(JournalObservation::PruneSucceeded) => 1]),
            ),
        );
    }

    private function runnerWith(TaskProcesses $processes): LongLivedTaskRunner
    {
        return new LongLivedTaskRunner(
            $processes,
            [new LongLivedTask(
                'replica-sync',
                static fn(): CallbackRunnable => new CallbackRunnable(static function (): void {}),
            )],
            new RestartPolicy(
                new ExponentialBackoff(
                    base: 0.5,
                    max: 30.0,
                    jitter: 0.0,
                ),
                60_000,
            ),
            $this->lifecycle,
            $this->clock,
        );
    }
}
