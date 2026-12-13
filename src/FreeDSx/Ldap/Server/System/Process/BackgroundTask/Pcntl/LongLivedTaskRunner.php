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

use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedTask;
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
        private readonly EventLogger $eventLogger,
    ) {}

    public function start(): void
    {
        foreach ($this->tasks as $index => $task) {
            $this->processes->start(
                $task->name,
                $task->run,
                function (ChildProcess $child) use ($index): void {
                    $this->children[$index] = $child;
                },
            );
        }
    }

    /**
     * Folds in what each running task has reported, and reaps any that exited.
     */
    public function tick(): void
    {
        foreach ($this->tasks as $index => $task) {
            $child = $this->children[$index] ?? null;
            if ($child === null) {
                continue;
            }
            if (!$this->processes->hasExited($child)) {
                $child->getReporter()?->collect();

                continue;
            }

            $this->children[$index] = null;
            $child->getReporter()?->release();
            $this->eventLogger->record(
                ServerEvent::TaskFailed,
                [
                    'task' => $task->name,
                    EventContext::REASON => 'exited',
                ],
            );
        }
    }

    /**
     * Forgets the running tasks, returning their processes for the caller to end.
     *
     * @return list<ChildProcess>
     */
    public function takeChildren(): array
    {
        $children = [];

        foreach ($this->tasks as $index => $task) {
            $child = $this->children[$index] ?? null;

            if ($child !== null) {
                $children[] = $child;
            }

            $this->children[$index] = null;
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
}
