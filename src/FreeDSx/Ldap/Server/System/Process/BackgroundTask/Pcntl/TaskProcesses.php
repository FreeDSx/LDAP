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
use function posix_kill;
use function usleep;

use const SIGKILL;
use const SIGTERM;
use const WNOHANG;

/**
 * Runs each background task in a process of its own, and tells when those processes end.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class TaskProcesses
{
    private Closure $childStart;

    public function __construct(
        private readonly ChildForker $childForker,
        private readonly EventLogger $eventLogger = new EventLogger(null),
        private readonly int $gracefulStopSeconds = 0,
        private readonly ChildReporterFactoryInterface $reporters = new NoChildReporters(),
    ) {
        $this->childStart = static function (): void {};
    }

    /**
     * @param Closure(): void $onStart run first in each task's process.
     */
    public function onChildStart(Closure $onStart): void
    {
        $this->childStart = $onStart;
    }

    /**
     * Starts a task in its own process, handing it over before any signal is handled.
     *
     * @param Closure(): void $run
     * @param Closure(ChildProcess): void $onStarted
     */
    public function start(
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
     * A child no wait can find any longer was already reaped elsewhere, which counts as exited.
     */
    public function hasExited(ChildProcess $child): bool
    {
        $status = 0;
        $result = pcntl_waitpid(
            $child->getPid(),
            $status,
            WNOHANG,
        );

        return $result === -1 || $result > 0;
    }

    /**
     * Signals each process to stop, waits up to the graceful budget for them to exit, then force-kills any stragglers.
     *
     * @param list<ChildProcess> $children
     */
    public function end(array $children): void
    {
        $pids = array_map(
            static fn(ChildProcess $child): int => $child->getPid(),
            $children,
        );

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
}
