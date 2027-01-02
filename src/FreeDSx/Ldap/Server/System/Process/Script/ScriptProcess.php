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

namespace FreeDSx\Ldap\Server\System\Process\Script;

use FreeDSx\Socket\SocketInterface;

use function proc_close;
use function proc_get_status;
use function proc_terminate;

/**
 * A PHP script that runs as a process of its own.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ScriptProcess
{
    private const SIGKILL = 9;

    private bool $isClosed = false;

    /**
     * @param resource $process
     * @param resource $connection What the socket reads from and writes to.
     */
    public function __construct(
        private $process,
        private $connection,
        private readonly SocketInterface $socket,
    ) {}

    /**
     * The connection to the script (the other end is its standard input).
     */
    public function socket(): SocketInterface
    {
        return $this->socket;
    }

    public function blockingWait(int $maxMicroseconds): BlockingWait
    {
        return new BlockingWait(
            $this->connection,
            $maxMicroseconds,
        );
    }

    public function id(): int
    {
        return proc_get_status($this->process)['pid'];
    }

    /**
     * Whether the process still runs (the system keeps a trace of one that ended until this is asked).
     */
    public function isRunning(): bool
    {
        return !$this->isClosed && proc_get_status($this->process)['running'];
    }

    public function exitCode(): int
    {
        return proc_get_status($this->process)['exitcode'];
    }

    /**
     * Has the system end the process, and does nothing when it cannot.
     */
    public function kill(): void
    {
        if ($this->isRunning()) {
            proc_terminate(
                $this->process,
                self::SIGKILL,
            );
        }
    }

    /**
     * Closes the connection and blocks until the process has ended, however it ends.
     */
    public function awaitEnd(): void
    {
        if ($this->isClosed) {
            return;
        }

        $this->isClosed = true;
        $this->socket->close();
        proc_close($this->process);
    }
}
