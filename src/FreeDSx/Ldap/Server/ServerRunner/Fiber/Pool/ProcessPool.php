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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool;

use FreeDSx\Ldap\Exception\ForkFailedException;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ProcessLostReason;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\ProcessCounters;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Process\Child\ChildExit;
use FreeDSx\Ldap\Server\System\Process\Child\ChildForker;
use FreeDSx\Socket\SocketServerInterface;
use Throwable;

use function array_keys;
use function is_int;
use function pcntl_waitpid;
use function posix_kill;

use const SIGKILL;
use const WNOHANG;

/**
 * Starts the processes of a pool, and replaces each one that ends.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ProcessPool
{
    /**
     * What a forked process ends with once it has reported an error.
     */
    private const EXITED_ON_ERROR = 1;

    /**
     * @param list<ProcessSlot> $slots
     */
    public function __construct(
        private readonly array $slots,
        private readonly ChildForker $forker,
        private readonly ProcessCounters $counters,
        private readonly ClockInterface $clock,
        private readonly EventLogger $events,
    ) {}

    /**
     * Starts what is missing, except for a process that ended too soon and has a delay to wait out.
     */
    public function startDue(SocketServerInterface $listener): void
    {
        foreach ($this->slots as $slot) {
            if ($slot->isDue($this->now())) {
                $this->start(
                    $slot,
                    $listener,
                );
            }
        }
    }

    /**
     * Has the processes that wait out a delay start with the others.
     */
    public function skipDelays(): void
    {
        foreach ($this->slots as $slot) {
            $slot->skipDelay();
        }
    }

    public function signal(int $signal): void
    {
        foreach ($this->running() as $pid) {
            posix_kill(
                $pid,
                $signal,
            );
        }
    }

    public function isRunning(): bool
    {
        return $this->running() !== [];
    }

    /**
     * Reaps each process that has ended, without waiting on any still running.
     */
    public function reap(): void
    {
        foreach ($this->running() as $index => $pid) {
            $status = 0;
            if (pcntl_waitpid($pid, $status, WNOHANG) !== 0) {
                $this->end(
                    $this->slots[$index],
                    is_int($status) ? ChildExit::fromStatus($status) : new ChildExit(),
                );
            }
        }
    }

    /**
     * Ends the processes still running, whatever they do.
     */
    public function kill(): void
    {
        $running = $this->running();
        $this->signal(SIGKILL);

        foreach ($running as $index => $pid) {
            $status = 0;
            pcntl_waitpid(
                $pid,
                $status,
            );
            $this->slots[$index]->ended(
                $this->now(),
                wasLost: true,
            );
        }

        // A log that fails must not leave a process behind.
        foreach (array_keys($running) as $index) {
            $this->events->record(
                ServerEvent::ShutdownForced,
                ['worker_id' => $this->slots[$index]->id],
            );
        }
    }

    /**
     * @return array<int, int> The process ids by the index of their slot.
     */
    private function running(): array
    {
        $running = [];
        foreach ($this->slots as $index => $slot) {
            $pid = $slot->pid();
            if ($pid !== null) {
                $running[$index] = $pid;
            }
        }

        return $running;
    }

    private function start(
        ProcessSlot $slot,
        SocketServerInterface $listener,
    ): void {
        try {
            $this->forker->start(
                fn() => $this->runForked(
                    $slot,
                    $listener,
                ),
                fn(int $pid) => $slot->started(
                    $pid,
                    $this->now(),
                ),
                fn(int $pid) => $this->reportDelay($slot),
            );
        } catch (ForkFailedException $e) {
            $slot->notStarted($this->now());
            $this->reportLost(
                $slot,
                ProcessLostReason::NotStarted,
                cause: $e,
            );
        }
    }

    private function runForked(
        ProcessSlot $slot,
        SocketServerInterface $listener,
    ): void {
        try {
            $slot->run($listener);
        } catch (Throwable $e) {
            $this->reportLost(
                $slot,
                ProcessLostReason::Error,
                cause: $e,
            );

            exit(self::EXITED_ON_ERROR);
        }

        exit(0);
    }

    private function end(
        ProcessSlot $slot,
        ChildExit $exit,
    ): void {
        $slot->ended(
            $this->now(),
            wasLost: $exit->exitCode !== 0,
        );
        // Its connections ended with it, and would otherwise count until another process takes its place.
        $this->counters->clearConnections($slot->id);
        $this->reportEnd(
            $slot,
            $exit,
        );
    }

    private function reportDelay(ProcessSlot $slot): void
    {
        $restarts = $slot->restarts();
        if ($restarts->delay() === 0.0) {
            return;
        }

        $this->events->record(
            ServerEvent::ProcessRestartDelayed,
            [
                'worker_id' => $slot->id,
                EventContext::CONSECUTIVE_FAILURES => $restarts->earlyEnds(),
                EventContext::BACKOFF_SECONDS => $restarts->delay(),
            ],
        );
    }

    private function reportEnd(
        ProcessSlot $slot,
        ChildExit $exit,
    ): void {
        if ($exit->signal !== null) {
            $this->reportLost(
                $slot,
                ProcessLostReason::Killed,
                [EventContext::SIGNAL => $exit->signal],
            );

            return;
        }

        if ($exit->exitCode > self::EXITED_ON_ERROR) {
            $this->reportLost(
                $slot,
                ProcessLostReason::Exited,
                [EventContext::EXIT_CODE => $exit->exitCode],
            );
        }
    }

    /**
     * @param array<string, mixed> $context
     */
    private function reportLost(
        ProcessSlot $slot,
        ProcessLostReason $reason,
        array $context = [],
        ?Throwable $cause = null,
    ): void {
        $this->events->record(
            ServerEvent::ProcessLost,
            [
                'worker_id' => $slot->id,
                EventContext::REASON => $reason->value,
            ] + $context,
            cause: $cause,
        );
    }

    private function now(): float
    {
        return (float) $this->clock->now()->format('U.u');
    }
}
