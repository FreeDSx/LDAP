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
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedTask;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\TaskLifecycle;
use FreeDSx\Ldap\Server\System\Process\Child\ChildExit;
use FreeDSx\Ldap\Server\System\Process\Child\ChildProcess;

/**
 * Runs each long-lived task in a process of its own until shutdown.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class LongLivedTaskRunner
{
    /**
     * @var array<int, ?ChildProcess>
     */
    private array $children = [];

    /**
     * @param list<LongLivedTask> $tasks
     */
    public function __construct(
        private readonly TaskProcesses $processes,
        private readonly array $tasks,
        private readonly TaskLifecycle $lifecycle,
    ) {}

    public function start(): void
    {
        foreach ($this->tasks as $index => $task) {
            try {
                $this->processes->start(
                    $task->name,
                    $task->run,
                    function (ChildProcess $child) use ($index, $task): void {
                        $this->children[$index] = $child;
                        $this->lifecycle->started($task->name);
                    },
                );
            } catch (ForkFailedException $e) {
                $this->lifecycle->failed(
                    $task->name,
                    TaskFailedReason::NotStarted,
                    cause: $e,
                );
            }
        }
    }

    /**
     * Folds in what each running task has reported, and reaps any that exited.
     */
    public function tick(): void
    {
        foreach ($this->tasks as $index => $task) {
            // A stop handled mid-reap would leave the task recorded as neither failed nor stopped.
            $ended = $this->processes->withSignalsHeld(fn(): ?ChildProcess => $this->reapIfExited(
                $index,
                $task->name,
            ));
            $ended?->getReporter()?->release();
        }
    }

    /**
     * Reports the running tasks stopped and forgets them, returning their processes for the caller to end.
     *
     * @return list<ChildProcess>
     */
    public function stop(): array
    {
        $children = [];

        foreach ($this->tasks as $index => $task) {
            $child = $this->children[$index] ?? null;
            $this->children[$index] = null;
            if ($child === null) {
                continue;
            }

            $children[] = $child;
            $this->lifecycle->stopped($task->name);
        }

        return $children;
    }

    /**
     * In a freshly forked process: close its copies of the tasks' channels and forget those tasks.
     */
    public function releaseInherited(): void
    {
        foreach ($this->children as $child) {
            $child?->getReporter()?->close();
        }
        $this->children = [];
    }

    /**
     * Records how the task's process ended and forgets it, returning that process once it has ended.
     */
    private function reapIfExited(
        int $index,
        string $name,
    ): ?ChildProcess {
        $child = $this->children[$index] ?? null;
        if ($child === null) {
            return null;
        }

        $exit = $this->processes->exitOf($child);
        if ($exit === null) {
            $child->getReporter()?->collect();

            return null;
        }

        $this->children[$index] = null;
        $this->recordExit(
            $name,
            $exit,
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
}
