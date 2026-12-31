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
use FreeDSx\Ldap\Server\System\Process\Child\ChildForker;
use FreeDSx\Ldap\Server\System\Process\Child\ChildProcess;
use FreeDSx\Ldap\Server\System\Process\Child\ChildReporter;
use FreeDSx\Ldap\Server\System\Process\Child\ChildReporterFactoryInterface;
use FreeDSx\Ldap\Server\System\Process\Child\NoChildReporters;
use Throwable;

use function array_filter;
use function microtime;
use function usleep;

use const SIGTERM;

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

        $this->childForker->start(
            'task ' . $name,
            fn(): never => $this->runTask(
                $name,
                $run,
                $reporter,
            ),
            $onStarted,
            static function (): void {},
            $reporter,
        );
    }

    /**
     * Runs the work with the handled signals held until it returns, which may start a task.
     *
     * @template T
     * @param Closure(): T $work
     * @return T
     */
    public function withSignalsHeld(Closure $work): mixed
    {
        return $this->childForker->withSignalsHeld($work);
    }

    /**
     * Signals each process to stop, waits up to the graceful budget for them to exit, then force-kills any stragglers.
     *
     * @param list<ChildProcess> $children
     */
    public function end(array $children): void
    {
        foreach ($children as $child) {
            $child->signal(SIGTERM);
        }

        $deadline = microtime(true) + $this->gracefulStopSeconds;
        $pending = $children;
        while ($pending !== [] && microtime(true) < $deadline) {
            $pending = array_filter(
                $pending,
                static fn(ChildProcess $child): bool => $child->reap() === null,
            );
            if ($pending !== []) {
                usleep(10000);
            }
        }

        foreach ($pending as $child) {
            $child->kill();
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
