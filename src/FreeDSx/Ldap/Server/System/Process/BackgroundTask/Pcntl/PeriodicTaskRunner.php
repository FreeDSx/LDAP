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
use FreeDSx\Ldap\Server\Logging\TaskFailedReason;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\PeriodicTask;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\TaskLifecycle;
use FreeDSx\Ldap\Server\System\Process\Child\ChildProcess;

use function microtime;

/**
 * On each task's cadence, forks a short-lived process to do one iteration so the parent keeps accepting.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PeriodicTaskRunner
{
    /**
     * @var array<int, PeriodicTaskState>
     */
    private array $states = [];

    /**
     * @param list<PeriodicTask> $tasks
     */
    public function __construct(
        private readonly TaskProcesses $processes,
        private readonly array $tasks,
        private readonly TaskLifecycle $lifecycle,
    ) {}

    public function hasTasks(): bool
    {
        return $this->tasks !== [];
    }

    public function tick(): void
    {
        $now = microtime(true);

        foreach ($this->tasks as $index => $task) {
            $state = $this->states[$index] ??= new PeriodicTaskState($now);

            // A shutdown signal handled mid-check can clear the state's child.
            $child = $state->child;
            if ($child !== null && $this->processes->exitOf($child) !== null) {
                $state->child = null;
                $child->getReporter()?->release();
            }
            if (!$this->isDue($task, $state, $now)) {
                continue;
            }

            $state->lastRunAt = $now;
            $this->runOnce(
                $task,
                $state,
            );
        }
    }

    /**
     * Forgets the runs in progress, returning their processes for the caller to end.
     *
     * @return list<ChildProcess>
     */
    public function takeChildren(): array
    {
        $children = [];

        foreach ($this->states as $state) {
            if ($state->child !== null) {
                $children[] = $state->child;
            }

            $state->child = null;
        }

        return $children;
    }

    /**
     * In a freshly forked process: close its copies of the runs' channels and forget those runs.
     */
    public function releaseInherited(): void
    {
        foreach ($this->states as $state) {
            $state->child?->getReporter()?->close();
            $state->child = null;
        }
    }

    /**
     * A run that cannot be started is left to the next interval.
     */
    private function runOnce(
        PeriodicTask $task,
        PeriodicTaskState $state,
    ): void {
        try {
            $this->processes->start(
                $task->name,
                $task->run,
                static function (ChildProcess $child) use ($state): void {
                    $state->child = $child;
                },
            );
        } catch (ForkFailedException $e) {
            $this->lifecycle->logFailure(
                $task->name,
                TaskFailedReason::NotStarted,
                cause: $e,
            );
        }
    }

    /**
     * A periodic task is due once its interval has passed and its last run has ended.
     */
    private function isDue(
        PeriodicTask $task,
        PeriodicTaskState $state,
        float $now,
    ): bool {
        return $state->child === null
            && ($now - $state->lastRunAt) >= $task->intervalSeconds;
    }
}
