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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Process\BackgroundTask;

use Closure;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Metrics\Observation\TaskState;
use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsRecorder;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedTask;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\PeriodicTask;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\SwooleBackgroundTasks;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\TaskLifecycle;
use PHPUnit\Framework\TestCase;
use Psr\Log\LogLevel;
use RuntimeException;
use Swoole\Coroutine;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;

final class SwooleBackgroundTasksTest extends TestCase
{
    use RequiresExtensionsTrait;

    private RecordingLogger $logger;

    private StoredMetricsRecorder $recorder;

    private TaskLifecycle $lifecycle;

    protected function setUp(): void
    {
        $this->requireSwoole();

        $this->logger = new RecordingLogger();
        $this->recorder = new StoredMetricsRecorder();
        $this->lifecycle = new TaskLifecycle(
            new EventLogger(
                $this->logger,
                EventLogPolicy::default(),
            ),
            $this->recorder,
        );
    }

    public function test_a_long_lived_task_that_throws_is_recorded_as_an_error_with_its_cause(): void
    {
        $this->start($this->tasksRunning(static function (): void {
            throw new RuntimeException('Task failure.');
        }));

        $context = $this->onlyFailureContext();
        self::assertSame(
            'error',
            $context[EventContext::REASON],
        );
        self::assertSame(
            RuntimeException::class,
            $context[EventContext::EXCEPTION_CLASS],
        );
    }

    public function test_a_long_lived_task_that_returns_before_shutdown_is_recorded_as_exited(): void
    {
        $this->start($this->tasksRunning(static function (): void {}));

        self::assertSame(
            'exited',
            $this->onlyFailureContext()[EventContext::REASON],
        );
    }

    public function test_a_long_lived_task_that_failed_is_counted_and_shown_failed(): void
    {
        $this->start($this->tasksRunning(static function (): void {
            throw new RuntimeException('Task failure.');
        }));

        $task = $this->recorder->snapshot()->tasks['test-task'] ?? null;
        self::assertSame(
            [TaskState::Failed, 1],
            [
                $task?->state,
                $task?->failures,
            ],
        );
    }

    public function test_a_long_lived_task_is_shown_running_while_it_runs(): void
    {
        $state = null;
        $subject = $this->tasksRunning(function () use (&$state): void {
            $state = $this->recorder->snapshot()->tasks['test-task']->state ?? null;
            throw new RuntimeException('Task failure.');
        });

        $this->start($subject);

        self::assertSame(
            TaskState::Running,
            $state,
        );
    }

    public function test_a_long_lived_task_that_returns_after_shutdown_is_recorded_as_started_then_stopped(): void
    {
        $subject = null;
        $subject = $this->tasksRunning(static function () use (&$subject): void {
            $subject?->stop();
        });

        $this->start($subject);

        self::assertSame(
            [
                ServerEvent::TaskStarted->value,
                ServerEvent::TaskStopped->value,
            ],
            $this->logger->events(),
        );
        self::assertSame(
            TaskState::Stopped,
            $this->recorder->snapshot()->tasks['test-task']->state ?? null,
        );
    }

    public function test_a_long_lived_task_that_throws_after_shutdown_is_logged_but_shown_stopped_and_not_counted(): void
    {
        $subject = null;
        $subject = $this->tasksRunning(static function () use (&$subject): void {
            $subject?->stop();
            throw new RuntimeException('Task failure.');
        });

        $this->start($subject);
        $task = $this->recorder->snapshot()->tasks['test-task'] ?? null;

        self::assertSame(
            [['error'], TaskState::Stopped, 0],
            [
                $this->logger->valuesOf(
                    ServerEvent::TaskFailed,
                    EventContext::REASON,
                ),
                $task?->state,
                $task?->failures,
            ],
        );
    }

    public function test_a_periodic_task_that_throws_is_logged_but_not_counted(): void
    {
        $subject = null;
        $subject = new SwooleBackgroundTasks(
            [
                new PeriodicTask(
                    'test-periodic',
                    0.001,
                    static function () use (&$subject): void {
                        $subject?->stop();
                        throw new RuntimeException('Task failure.');
                    },
                ),
            ],
            [],
            $this->lifecycle,
        );

        $this->start($subject);

        self::assertSame(
            [['error'], []],
            [
                $this->logger->valuesOf(
                    ServerEvent::TaskFailed,
                    EventContext::REASON,
                ),
                $this->recorder->snapshot()->tasks,
            ],
        );
    }

    public function test_a_stop_ends_a_periodic_wait_without_running_the_task_again(): void
    {
        $runs = 0;
        $subject = new SwooleBackgroundTasks(
            [
                new PeriodicTask(
                    'test-periodic',
                    2.0,
                    static function () use (&$runs): void {
                        $runs++;
                    },
                ),
            ],
            [],
            $this->lifecycle,
        );
        $started = microtime(true);

        Coroutine\run(static function () use ($subject): void {
            $subject->start();
            Coroutine::create(static function () use ($subject): void {
                Coroutine::sleep(0.01);
                $subject->stop();
            });
        });

        self::assertSame(
            0,
            $runs,
        );
        self::assertLessThan(
            1.0,
            microtime(true) - $started,
        );
    }

    /**
     * @param Closure(): void $run
     */
    private function tasksRunning(Closure $run): SwooleBackgroundTasks
    {
        return new SwooleBackgroundTasks(
            [],
            [
                new LongLivedTask(
                    'test-task',
                    $run,
                ),
            ],
            $this->lifecycle,
        );
    }

    private function start(SwooleBackgroundTasks $subject): void
    {
        Coroutine\run(static function () use ($subject): void {
            $subject->start();
        });
    }

    /**
     * @return array<string, mixed>
     */
    private function onlyFailureContext(): array
    {
        $failures = array_values(array_filter(
            $this->logger->records,
            static fn(array $record): bool => ($record['context'][EventContext::EVENT] ?? null)
                === ServerEvent::TaskFailed->value,
        ));
        self::assertCount(
            1,
            $failures,
        );
        $record = $failures[0];
        self::assertSame(
            LogLevel::ERROR,
            $record['level'],
        );
        self::assertSame(
            'test-task',
            $record['context'][EventContext::TASK],
        );

        return $record['context'];
    }
}
