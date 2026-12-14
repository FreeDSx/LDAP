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
use FreeDSx\Ldap\Server\Logging\TaskFailedReason;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\TaskLifecycle;
use FreeDSx\Ldap\Server\System\Process\Child\ChildExit;
use FreeDSx\Ldap\Server\System\Process\Child\ChildForker;
use FreeDSx\Ldap\Server\System\Process\Child\ChildProcess;
use FreeDSx\Ldap\Server\System\Process\Child\ChildReporter;
use FreeDSx\Ldap\Server\System\Process\Child\ChildReporterFactoryInterface;
use FreeDSx\Ldap\Server\System\Process\Child\NoChildReporters;
use Throwable;

use function array_map;
use function is_int;
use function microtime;
use function pcntl_waitpid;
use function posix_kill;
use function usleep;

use const SIGKILL;
use const SIGTERM;
use const WNOHANG;

/**
 * Runs each background task in a process of its own, and tells when and how those processes end.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class TaskProcesses
{
    /**
     * A task that logged its own failure exits with this, which tells the parent not to log it again.
     */
    public const REPORTED_FAILURE_EXIT_CODE = 70;

    private Closure $childStart;

    public function __construct(
        private readonly ChildForker $childForker,
        private readonly TaskLifecycle $lifecycle = new TaskLifecycle(),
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
     * @throws ForkFailedException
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

            throw $e;
        }
    }

    /**
     * How the child ended, or null while it runs.
     */
    public function exitOf(ChildProcess $child): ?ChildExit
    {
        $status = 0;
        $result = pcntl_waitpid(
            $child->getPid(),
            $status,
            WNOHANG,
        );

        if ($result === 0) {
            return null;
        }

        // A child no wait can find any longer was already reaped elsewhere, which leaves how it ended unknown.
        return $result === -1 || !is_int($status)
            ? new ChildExit()
            : ChildExit::fromStatus($status);
    }

    /**
     * Runs the work with the handled signals held until it returns.
     *
     * @template T
     * @param Closure(): T $work
     * @return T
     */
    public function withSignalsHeld(Closure $work): mixed
    {
        $this->childForker->blockSignals();

        try {
            return $work();
        } finally {
            $this->childForker->unblockSignals();
        }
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
            $this->lifecycle->logFailure(
                $name,
                TaskFailedReason::Error,
                cause: $e,
            );
            $exitCode = self::REPORTED_FAILURE_EXIT_CODE;
        }

        $reporter?->finish();

        exit($exitCode);
    }
}
