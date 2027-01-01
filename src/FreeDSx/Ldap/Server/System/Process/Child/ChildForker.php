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

namespace FreeDSx\Ldap\Server\System\Process\Child;

use Closure;
use FreeDSx\Ldap\Exception\ForkFailedException;
use FreeDSx\Ldap\Server\System\Process\ProcessTitle;
use Throwable;

use function array_diff;
use function array_filter;
use function array_values;
use function is_array;
use function is_int;
use function pcntl_fork;
use function pcntl_get_last_error;
use function pcntl_sigprocmask;
use function pcntl_strerror;
use function sprintf;

use const SIG_BLOCK;
use const SIG_UNBLOCK;
use const SIGHUP;
use const SIGINT;
use const SIGQUIT;
use const SIGTERM;
use const SIGURG;
use const SIGUSR1;
use const SIGUSR2;

/**
 * Starts a child process with signals held blocked across the fork.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ChildForker
{
    /**
     * Every signal a server process or its children handle.
     */
    private const BLOCKED_SIGNALS = [
        SIGINT,
        SIGTERM,
        SIGQUIT,
        SIGHUP,
        SIGUSR1,
        SIGUSR2,
        SIGURG,
    ];

    public function __construct(private readonly ProcessTitle $title = new ProcessTitle()) {}

    /**
     * Runs the child's work in a new process, and returns the child after any work the parent has with it.
     *
     * @param string $name what the child is called in a list of processes.
     * @param Closure(): void $inChild must call unblockSignals() once its own handlers are installed.
     * @param ?Closure(ChildProcess): void $track records the child, which is killed and reaped when recording it fails.
     * @param ?Closure(ChildProcess): void $inParent runs once the child is tracked, before the signals are released.
     * @param ?ChildReporter $reporter carries the child's metrics, and is closed when the fork fails.
     * @throws ForkFailedException
     */
    public function start(
        string $name,
        Closure $inChild,
        ?Closure $track = null,
        ?Closure $inParent = null,
        ?ChildReporter $reporter = null,
    ): ChildProcess {
        $previous = $this->holdSignals();

        $pid = $this->fork();
        if ($pid === 0) {
            $this->runChild(
                $name,
                $inChild,
            );
        }

        try {
            if ($pid === -1) {
                $reporter?->close();
                $this->throwForkFailed();
            }
            $child = new ChildProcess(
                $pid,
                $reporter,
            );
            if ($track !== null) {
                $this->handOver(
                    $child,
                    $track,
                );
            }
            $reporter?->inParent();
            if ($inParent !== null) {
                $inParent($child);
            }

            return $child;
        } finally {
            $this->restoreSignals($previous);
        }
    }

    /**
     * Runs the work with the handled signals held, then restores the signal mask it found.
     *
     * @template T
     * @param Closure(): T $work
     * @return T
     */
    public function withSignalsHeld(Closure $work): mixed
    {
        $previous = $this->holdSignals();

        try {
            return $work();
        } finally {
            $this->restoreSignals($previous);
        }
    }

    /**
     * Holds the handled signals until they are unblocked or the process ends.
     */
    public function blockSignals(): void
    {
        pcntl_sigprocmask(
            SIG_BLOCK,
            self::BLOCKED_SIGNALS,
        );
    }

    /**
     * Delivers the signals held since the fork.
     */
    public function unblockSignals(): void
    {
        pcntl_sigprocmask(
            SIG_UNBLOCK,
            self::BLOCKED_SIGNALS,
        );
    }

    protected function fork(): int
    {
        return @pcntl_fork();
    }

    /**
     * @throws ForkFailedException
     */
    private function throwForkFailed(): never
    {
        throw new ForkFailedException(sprintf(
            'Unable to fork a child process: %s',
            pcntl_strerror(pcntl_get_last_error()),
        ));
    }

    /**
     * Blocks the handled signals, returning the signal mask in place before.
     *
     * @return array<int>
     */
    private function holdSignals(): array
    {
        $previous = [];
        pcntl_sigprocmask(
            SIG_BLOCK,
            self::BLOCKED_SIGNALS,
            $previous,
        );

        return is_array($previous)
            ? array_filter(
                $previous,
                is_int(...),
            )
            : [];
    }

    /**
     * Delivers the handled signals the earlier mask did not block, leaving any it did held.
     *
     * @param array<int> $previous
     */
    private function restoreSignals(array $previous): void
    {
        $released = array_values(array_diff(
            self::BLOCKED_SIGNALS,
            $previous,
        ));
        if ($released === []) {
            return;
        }

        pcntl_sigprocmask(
            SIG_UNBLOCK,
            $released,
        );
    }

    /**
     * Kills and reaps a child the parent failed to track, which would otherwise outlive it unreaped.
     *
     * @param Closure(ChildProcess): void $track
     */
    private function handOver(
        ChildProcess $child,
        Closure $track,
    ): void {
        try {
            $track($child);
        } catch (Throwable $e) {
            $child->kill();
            $child->awaitEnd();

            throw $e;
        }
    }

    /**
     * @param Closure(): void $inChild
     */
    private function runChild(
        string $name,
        Closure $inChild,
    ): never {
        try {
            $this->title->name($name);
            $inChild();
        } finally {
            // A child never returns into the parent's code, even when its work throws.
            exit(1);
        }
    }
}
