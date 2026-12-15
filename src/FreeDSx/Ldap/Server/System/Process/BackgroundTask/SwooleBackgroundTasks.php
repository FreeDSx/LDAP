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
use FreeDSx\Ldap\Server\System\Clock\Sleeper\CoroutineStoppableSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\StoppableSleeperInterface;
use FreeDSx\Ldap\Server\System\Clock\SystemClock;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartPolicy;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartTracker;
use Swoole\Coroutine;
use Swoole\Coroutine\Channel;
use Throwable;

use const SWOOLE_CHANNEL_CLOSED;

/**
 * Runs periodic and long-lived background tasks as background coroutines under Swoole.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class SwooleBackgroundTasks implements BackgroundTasksInterface
{
    private bool $stopping = false;

    /**
     * @var list<Channel<mixed>>
     */
    private array $wakeups = [];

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
     * @param StoppableSleeperInterface $restartSleeper Waits out the restart delays, which a stop ends.
     */
    public function __construct(
        private readonly array $periodicTasks,
        private readonly array $longLivedTasks,
        private readonly RestartPolicy $restartPolicy,
        private readonly TaskLifecycle $lifecycle = new TaskLifecycle(),
        private readonly StoppableSleeperInterface $restartSleeper = new CoroutineStoppableSleeper(),
        private readonly ClockInterface $clock = new SystemClock(),
    ) {}

    public function onChildStart(Closure $onStart): void
    {
        // Coroutine workers share the parent's memory; there is nothing to release.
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
            $this->startPeriodic($task);
        }
        foreach ($this->longLivedTasks as $task) {
            Coroutine::create(fn() => $this->superviseLongLived($task));
        }
    }

    public function tick(): void
    {
        // Coroutines are self-managing; there is nothing to reap between accepts.
    }

    public function releaseInherited(): void
    {
        // Coroutine tasks hold no channels to a parent; there is nothing to release.
    }

    public function stop(): void
    {
        $this->stopping = true;

        // Closing wakes each periodic wait from any context, where a push outside a coroutine is a fatal error.
        foreach ($this->wakeups as $wakeup) {
            $wakeup->close();
        }
        $this->restartSleeper->stop();
        foreach ($this->running as $instance) {
            $instance->stop();
        }
    }

    private function startPeriodic(PeriodicTask $task): void
    {
        $wakeup = new Channel(1);
        $this->wakeups[] = $wakeup;

        Coroutine::create(function () use ($task, $wakeup): void {
            while (!$this->stopping) {
                $wakeup->pop($task->intervalSeconds);
                // A stop closes the channel, which ends the wait early as an elapsed interval would.
                if ($wakeup->errCode === SWOOLE_CHANNEL_CLOSED) {
                    break;
                }

                $error = $this->attempt($task->run);
                if ($error !== null) {
                    $this->lifecycle->logFailure(
                        $task->name,
                        TaskFailedReason::Error,
                        cause: $error,
                    );
                }
            }
        });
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
            $this->restartSleeper->sleep($restarts->ended($ranFor));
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
     * Runs a task body, catching what it throws so an unhandled exception does not silently kill the coroutine.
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
