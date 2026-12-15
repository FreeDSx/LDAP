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

namespace FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl;

use FreeDSx\Ldap\Exception\ForkFailedException;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\TaskFailedReason;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Clock\EpochMicroseconds;
use FreeDSx\Ldap\Server\System\Clock\SystemClock;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedTask;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\TaskLifecycle;
use FreeDSx\Ldap\Server\System\Process\Child\ChildExit;
use FreeDSx\Ldap\Server\System\Process\Child\ChildProcess;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartPolicy;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartTracker;

/**
 * Runs each long-lived task in a process of its own until shutdown, starting it again whenever it ends before then.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class LongLivedTaskRunner
{
    /**
     * @var array<int, LongLivedTaskState>
     */
    private array $states = [];

    private bool $isStopped = false;

    /**
     * @param list<LongLivedTask> $tasks
     */
    public function __construct(
        private readonly TaskProcesses $processes,
        private readonly array $tasks,
        private readonly RestartPolicy $restartPolicy,
        private readonly TaskLifecycle $lifecycle,
        private readonly ClockInterface $clock = new SystemClock(),
    ) {}

    public function hasTasks(): bool
    {
        return $this->tasks !== [];
    }

    public function start(): void
    {
        // A stop handled between two starts would leave the tasks started after it running past shutdown.
        $this->processes->withSignalsHeld(function (): void {
            if ($this->isStopped) {
                return;
            }

            foreach ($this->tasks as $index => $task) {
                $this->states[$index] = new LongLivedTaskState(new RestartTracker($this->restartPolicy));
                $this->launch(
                    $task,
                    $this->states[$index],
                );
            }
        });
    }

    /**
     * Folds in what each running task has reported, reaps any that exited, and starts again any that are due.
     */
    public function tick(): void
    {
        $now = $this->now();

        foreach ($this->states as $index => $state) {
            // A stop handled mid-check could record a task as neither failed nor stopped, or start it after shutdown.
            $ended = $this->processes->withSignalsHeld(fn(): ?ChildProcess => $this->maintain(
                $this->tasks[$index],
                $state,
                $now,
            ));
            $ended?->getReporter()?->release();
        }
    }

    /**
     * Starts no task again, reports those running or waiting to start as stopped, and hands back their processes.
     *
     * @return list<ChildProcess>
     */
    public function stop(): array
    {
        $this->isStopped = true;
        $children = [];

        foreach ($this->states as $index => $state) {
            $child = $state->child;
            $isUp = $child !== null || $state->restartAt !== null;
            $state->child = null;
            $state->restartAt = null;
            if ($child !== null) {
                $children[] = $child;
            }
            if ($isUp) {
                $this->lifecycle->stopped($this->tasks[$index]->name);
            }
        }

        return $children;
    }

    /**
     * In a freshly forked process: close its copies of the tasks' channels and forget those tasks.
     */
    public function releaseInherited(): void
    {
        foreach ($this->states as $state) {
            $state->child?->getReporter()?->close();
        }
        $this->states = [];
    }

    /**
     * Reaps the task's process once it exits, or starts the task again once it is due, returning a process that exited.
     */
    private function maintain(
        LongLivedTask $task,
        LongLivedTaskState $state,
        float $now,
    ): ?ChildProcess {
        $child = $state->child;
        if ($child !== null) {
            return $this->reapIfExited(
                $task,
                $state,
                $child,
                $now,
            );
        }
        if ($state->restartAt !== null && $now >= $state->restartAt) {
            $this->launch(
                $task,
                $state,
            );
        }

        return null;
    }

    private function reapIfExited(
        LongLivedTask $task,
        LongLivedTaskState $state,
        ChildProcess $child,
        float $now,
    ): ?ChildProcess {
        $exit = $this->processes->exitOf($child);
        if ($exit === null) {
            $child->getReporter()?->collect();

            return null;
        }

        $state->child = null;
        $this->recordExit(
            $task->name,
            $exit,
        );
        $this->scheduleRestart(
            $state,
            $now - $state->startedAt,
            $now,
        );

        return $child;
    }

    private function recordExit(
        string $name,
        ChildExit $exit,
    ): void {
        if ($exit->exitCode === TaskProcesses::REPORTED_FAILURE_EXIT_CODE) {
            $this->lifecycle->failedAsReported($name);

            return;
        }
        if ($exit->signal !== null) {
            $this->lifecycle->failed(
                $name,
                TaskFailedReason::Killed,
                [EventContext::SIGNAL => $exit->signal],
            );

            return;
        }

        $this->lifecycle->failed(
            $name,
            TaskFailedReason::Exited,
            $exit->exitCode === null
                ? []
                : [EventContext::EXIT_CODE => $exit->exitCode],
        );
    }

    /**
     * Starts the task in a fresh process, or schedules another try when it cannot be started.
     */
    private function launch(
        LongLivedTask $task,
        LongLivedTaskState $state,
    ): void {
        $state->restartAt = null;

        try {
            $this->processes->start(
                $task->name,
                static function () use ($task): void {
                    ($task->make)()->run();
                },
                function (ChildProcess $child) use ($task, $state): void {
                    $state->child = $child;
                    $state->startedAt = $this->now();
                    $this->lifecycle->started(
                        $task->name,
                        $state->restarts,
                    );
                },
            );
        } catch (ForkFailedException $e) {
            // A start that could not fork still counts as one, which makes the next start a restart.
            $state->restarts->started();
            $this->lifecycle->failed(
                $task->name,
                TaskFailedReason::NotStarted,
                cause: $e,
            );
            $this->scheduleRestart(
                $state,
                0.0,
                $this->now(),
            );
        }
    }

    private function scheduleRestart(
        LongLivedTaskState $state,
        float $ranForSeconds,
        float $now,
    ): void {
        $state->restartAt = $now + $state->restarts->ended((int) ($ranForSeconds * 1000));
    }

    /**
     * The current time in seconds.
     */
    private function now(): float
    {
        return EpochMicroseconds::fromDateTime($this->clock->now()) / 1_000_000;
    }
}
