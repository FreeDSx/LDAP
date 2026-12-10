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
use FreeDSx\Ldap\Exception\ForkFailedException;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\System\Process\Child\ChildForker;
use FreeDSx\Ldap\Server\System\Process\Child\ChildProcess;
use FreeDSx\Ldap\Server\System\Process\Child\ChildReporter;
use FreeDSx\Ldap\Server\System\Process\Child\ChildReporterFactoryInterface;
use FreeDSx\Ldap\Server\System\Process\Child\NoChildReporters;
use Throwable;

use function array_map;
use function microtime;
use function pcntl_waitpid;
use function posix_getpid;
use function posix_kill;
use function usleep;

use const SIGTERM;
use const WNOHANG;

/**
 * Runs periodic and long-lived background tasks as forked child processes under PCNTL.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class PcntlBackgroundTasks implements BackgroundTasksInterface
{
    /**
     * @var array<int, PeriodicTaskState>
     */
    private array $periodicState = [];

    /**
     * @var array<int, ?ChildProcess>
     */
    private array $longLivedChildren = [];

    private Closure $childStart;

    /**
     * Only the owner PID may interact with the tasks it created.
     */
    private readonly int $ownerPid;

    /**
     * @param list<PeriodicTask> $periodicTasks
     * @param list<LongLivedTask> $longLivedTasks
     */
    public function __construct(
        private readonly ChildForker $childForker,
        private readonly array $periodicTasks,
        private readonly array $longLivedTasks,
        private readonly EventLogger $eventLogger = new EventLogger(null),
        private readonly int $gracefulStopSeconds = 0,
        private readonly ChildReporterFactoryInterface $reporters = new NoChildReporters(),
    ) {
        $this->childStart = static function (): void {};
        $this->ownerPid = posix_getpid();
    }

    public function onChildStart(Closure $onStart): void
    {
        $this->childStart = $onStart;
    }

    public function start(): void
    {
        if (!$this->ownsTasks()) {
            return;
        }

        foreach ($this->longLivedTasks as $index => $task) {
            $this->startTask(
                $task->name,
                $task->run,
                function (ChildProcess $child) use ($index): void {
                    $this->longLivedChildren[$index] = $child;
                },
            );
        }
    }

    public function tick(): void
    {
        if (!$this->ownsTasks()) {
            return;
        }

        $this->maintainLongLived();
        $this->maintainPeriodic();
    }

    public function stop(): void
    {
        if (!$this->ownsTasks()) {
            return;
        }
        $children = [];

        foreach ($this->longLivedTasks as $index => $task) {
            $child = $this->longLivedChildren[$index] ?? null;

            if ($child !== null) {
                $children[] = $child;
            }

            $this->longLivedChildren[$index] = null;
        }

        foreach ($this->periodicState as $state) {
            if ($state->child !== null) {
                $children[] = $state->child;
            }

            $state->child = null;
        }

        $this->endChildren(array_map(
            static fn(ChildProcess $child): int => $child->getPid(),
            $children,
        ));
    }

    public function releaseInherited(): void
    {
        foreach ($this->longLivedChildren as $child) {
            $child?->getReporter()?->close();
        }
        $this->longLivedChildren = [];

        foreach ($this->periodicState as $state) {
            $state->child?->getReporter()?->close();
            $state->child = null;
        }
    }

    /**
     * Signal every task to stop, wait up to the graceful budget for them to exit, then force-kill any stragglers.
     *
     * @param list<int> $pids
     */
    private function endChildren(array $pids): void
    {
        foreach ($pids as $pid) {
            posix_kill(
                $pid,
                SIGTERM,
            );
        }

        $deadline = microtime(true) + $this->gracefulStopSeconds;
        $pending = $pids;
        while ($pending !== [] && microtime(true) < $deadline) {
            $pending = $this->reapExited($pending);
            if ($pending !== []) {
                usleep(10000);
            }
        }

        foreach ($pending as $pid) {
            posix_kill(
                $pid,
                SIGKILL,
            );
            $status = 0;
            pcntl_waitpid(
                $pid,
                $status,
            );
        }
    }

    /**
     * @param list<int> $pids
     * @return list<int> those not yet reaped
     */
    private function reapExited(array $pids): array
    {
        $pending = [];

        foreach ($pids as $pid) {
            $status = 0;

            if (pcntl_waitpid($pid, $status, WNOHANG) === 0) {
                $pending[] = $pid;
            }
        }

        return $pending;
    }

    /**
     * On each task's cadence, fork a short-lived child to do one iteration so the parent keeps accepting.
     */
    private function maintainPeriodic(): void
    {
        $now = microtime(true);

        foreach ($this->periodicTasks as $index => $task) {
            $state = $this->periodicState[$index] ??= new PeriodicTaskState($now);

            // A shutdown signal handled mid-check can clear the state's child.
            $child = $state->child;
            if ($child !== null && $this->pidExited($child->getPid())) {
                $state->child = null;
                $child->getReporter()?->release();
            }
            if (!$this->isDue($task, $state, $now)) {
                continue;
            }

            $state->lastRunAt = $now;
            $this->startTask(
                $task->name,
                $task->run,
                static function (ChildProcess $child) use ($state): void {
                    $state->child = $child;
                },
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

    /**
     * Folds in what each running task has reported, and reaps any that exited.
     */
    private function maintainLongLived(): void
    {
        foreach ($this->longLivedTasks as $index => $task) {
            $child = $this->longLivedChildren[$index] ?? null;
            if ($child === null) {
                continue;
            }
            if (!$this->pidExited($child->getPid())) {
                $child->getReporter()?->collect();

                continue;
            }

            $this->longLivedChildren[$index] = null;
            $child->getReporter()?->release();
            $this->recordTaskFailed(
                $task->name,
                'exited',
            );
        }
    }

    /**
     * Starts a task in its own process, recording it before any signal is handled.
     *
     * @param Closure(): void $run
     * @param Closure(ChildProcess): void $onStarted
     */
    private function startTask(
        string $name,
        Closure $run,
        Closure $onStarted,
    ): void {
        $reporter = $this->reporters->openChildReporter();

        try {
            $this->childForker->start(
                fn(): never => $this->runTask(
                    $name,
                    $run,
                    $reporter,
                ),
                static function (int $pid) use ($reporter, $onStarted): void {
                    $onStarted(new ChildProcess(
                        $pid,
                        $reporter,
                    ));
                },
                static function () use ($reporter): void {
                    $reporter?->inParent();
                },
            );
        } catch (ForkFailedException $e) {
            $reporter?->close();
            $this->recordTaskFailed(
                $name,
                'not_started',
                $e,
            );
        }
    }

    /**
     * @param Closure(): void $run
     */
    private function runTask(
        string $name,
        Closure $run,
        ?ChildReporter $reporter,
    ): never {
        $exitCode = 0;

        try {
            ($this->childStart)();
            $reporter?->inChild();
            $this->childForker->unblockSignals();
            $run();
        } catch (Throwable $e) {
            $this->recordTaskFailed(
                $name,
                'error',
                $e,
            );
            $exitCode = 1;
        }

        $reporter?->finish();

        exit($exitCode);
    }

    private function recordTaskFailed(
        string $name,
        string $reason,
        ?Throwable $cause = null,
    ): void {
        $this->eventLogger->record(
            ServerEvent::TaskFailed,
            [
                'task' => $name,
                EventContext::REASON => $reason,
            ],
            cause: $cause,
        );
    }

    private function ownsTasks(): bool
    {
        return posix_getpid() === $this->ownerPid;
    }

    private function pidExited(?int $pid): bool
    {
        if ($pid === null) {
            return false;
        }

        $status = 0;
        $result = pcntl_waitpid(
            $pid,
            $status,
            WNOHANG,
        );

        return $result === -1 || $result > 0;
    }
}
