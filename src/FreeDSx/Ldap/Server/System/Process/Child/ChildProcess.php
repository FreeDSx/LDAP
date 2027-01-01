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

use function is_int;
use function pcntl_waitpid;
use function posix_kill;

use const SIGKILL;
use const SIGTERM;
use const WNOHANG;

/**
 * A process its parent has forked, and how it ended once it has.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ChildProcess
{
    private ?ChildExit $exit = null;

    public function __construct(
        private readonly int $pid,
        private readonly ?ChildReporter $reporter = null,
    ) {}

    public function getPid(): int
    {
        return $this->pid;
    }

    public function getReporter(): ?ChildReporter
    {
        return $this->reporter;
    }

    /**
     * Sends a signal, unless the child was already reaped.
     */
    public function signal(int $signal): void
    {
        // The system may have given the id to another program by then.
        if ($this->exit !== null) {
            return;
        }

        posix_kill(
            $this->pid,
            $signal,
        );
    }

    /**
     * How the child ended, or null while it runs.
     */
    public function reap(): ?ChildExit
    {
        return $this->exit ??= $this->wait(WNOHANG);
    }

    /**
     * Asks the child to finish its work and end.
     */
    public function stop(): void
    {
        $this->signal(SIGTERM);
    }

    /**
     * Ends the child whatever it does, without waiting until it is gone.
     */
    public function kill(): void
    {
        $this->signal(SIGKILL);
    }

    public function awaitEnd(): void
    {
        $this->exit ??= $this->wait();
    }

    private function wait(int $flags = 0): ?ChildExit
    {
        $status = 0;
        $result = pcntl_waitpid(
            $this->pid,
            $status,
            $flags,
        );

        if ($result === 0) {
            return null;
        }

        // A child no wait can find any longer was already reaped elsewhere, which leaves how it ended unknown.
        return $result === -1 || !is_int($status)
            ? new ChildExit()
            : ChildExit::fromStatus($status);
    }
}
