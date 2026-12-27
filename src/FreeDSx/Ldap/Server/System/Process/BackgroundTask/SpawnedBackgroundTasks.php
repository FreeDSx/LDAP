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

namespace FreeDSx\Ldap\Server\System\Process\BackgroundTask;

use Closure;
use FreeDSx\Ldap\Server\Logging\TaskFailedReason;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Clock\EpochMicroseconds;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\StoppableSleeperInterface;
use FreeDSx\Ldap\Server\System\Clock\SystemClock;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartPolicy;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartTracker;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\TaskSpawnerInterface;
use Throwable;

/**
 * Runs periodic and long-lived background tasks alongside each other in one process.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SpawnedBackgroundTasks implements BackgroundTasksInterface
{
    private bool $stopping = false;

    /**
     * The instance each long-lived task is running, for a stop to reach.
     *
     * @var array<string, LongLivedRunnableInterface>
     */
    private array $running = [];

    private bool $replacesLostProcess = false;

    /**
     * @param list<PeriodicTask> $periodicTasks
     * @param list<LongLivedTask> $longLivedTasks
     * @param StoppableSleeperInterface $sleeper Waits out the intervals and restart delays until a stop.
     */
    public function __construct(
        private readonly array $periodicTasks,
        private readonly array $longLivedTasks,
        private readonly RestartPolicy $restartPolicy,
        private readonly TaskSpawnerInterface $spawner,
        private readonly StoppableSleeperInterface $sleeper,
        private readonly TaskLifecycle $lifecycle = new TaskLifecycle(),
        private readonly ClockInterface $clock = new SystemClock(),
    ) {}

    public function onChildStart(Closure $onStart): void
    {
        // The tasks share this process's memory; there is nothing to release.
    }

    public function hasTasks(): bool
    {
        return $this->periodicTasks !== [] || $this->longLivedTasks !== [];
    }

    public function recordLostProcess(): void
    {
        $this->replacesLostProcess = true;

        foreach ($this->longLivedTasks as $task) {
            $this->lifecycle->failed(
                $task->name,
                TaskFailedReason::Exited,
            );
        }
    }

    public function start(): void
    {
        foreach ($this->periodicTasks as $task) {
            $this->spawner->spawn(function () use ($task): void {
                $this->repeatPeriodic($task);
            });
        }
        foreach ($this->longLivedTasks as $task) {
            $this->spawner->spawn(function () use ($task): void {
                $this->superviseLongLived($task);
            });
        }
    }

    public function tick(): void
    {
        // The tasks are self-managing; there is nothing to reap between accepts.
    }

    public function releaseInherited(): void
    {
        // The tasks hold no channels to a parent; there is nothing to release.
    }

    public function stop(): void
    {
        $this->stopping = true;

        $this->sleeper->stop();
        foreach ($this->running as $instance) {
            $instance->stop();
        }
    }

    private function repeatPeriodic(PeriodicTask $task): void
    {
        $this->sleeper->sleep($task->intervalSeconds);

        while (!$this->stopping) {
            $error = $this->attempt($task->run);
            if ($error !== null) {
                $this->lifecycle->logFailure(
                    $task->name,
                    TaskFailedReason::Error,
                    cause: $error,
                );
            }

            $this->sleeper->sleep($task->intervalSeconds);
        }
    }

    /**
     * Runs a fresh instance of the task until shutdown, starting another after a delay whenever one ends before then.
     */
    private function superviseLongLived(LongLivedTask $task): void
    {
        // A stop before the first start leaves nothing to report stopped.
        if ($this->stopping) {
            return;
        }

        $restarts = new RestartTracker($this->restartPolicy);

        // The lost process's run of the task was its first start, which makes this one a restart.
        if ($this->replacesLostProcess) {
            $restarts->started();
        }

        while (($ranFor = $this->runOnce($task, $restarts)) !== null) {
            $this->sleeper->sleep($restarts->ended($ranFor));
        }

        $this->lifecycle->stopped($task->name);
    }

    /**
     * Runs and records one fresh instance of the task, returning the milliseconds it ran, or null once stopping.
     */
    private function runOnce(
        LongLivedTask $task,
        RestartTracker $restarts,
    ): ?int {
        if ($this->stopping) {
            return null;
        }

        $startedAt = $this->now();
        $this->lifecycle->started(
            $task->name,
            $restarts,
        );
        $error = $this->attempt(function () use ($task): void {
            $instance = ($task->make)();
            $this->running[$task->name] = $instance;
            // A stop while the instance was built could not reach it.
            if (!$this->stopping) {
                $instance->run();
            }
        });
        unset($this->running[$task->name]);

        if (!$this->recordEnd($task->name, $error)) {
            return null;
        }

        return (int) (($this->now() - $startedAt) * 1000);
    }

    /**
     * Counts an end before shutdown as a failure, and only logs an error a stop interrupted, returning whether to restart.
     */
    private function recordEnd(
        string $name,
        ?Throwable $error,
    ): bool {
        if ($this->stopping && $error !== null) {
            $this->lifecycle->logFailure(
                $name,
                TaskFailedReason::Error,
                cause: $error,
            );
        }
        if ($this->stopping) {
            return false;
        }

        $this->lifecycle->failed(
            $name,
            $error === null
                ? TaskFailedReason::Exited
                : TaskFailedReason::Error,
            cause: $error,
        );

        return true;
    }

    /**
     * Nothing outside the spawned task could handle what its body throws.
     *
     * @param Closure(): void $run
     */
    private function attempt(Closure $run): ?Throwable
    {
        try {
            $run();
        } catch (Throwable $e) {
            return $e;
        }

        return null;
    }

    /**
     * The current time in seconds.
     */
    private function now(): float
    {
        return EpochMicroseconds::fromDateTime($this->clock->now()) / 1_000_000;
    }
}
