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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Started;

use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\RunningProcessInterface;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Process\Child\ChildExit;
use FreeDSx\Ldap\Server\System\Process\Script\ScriptProcess;
use FreeDSx\Socket\SharedSocket;

/**
 * A process that runs the script for a worker, and is told what to do over a connection.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class StartedProcess implements RunningProcessInterface
{
    /**
     * How long it may take to open what the pool shares with it.
     */
    private const OPEN_SECONDS = 30;

    private readonly int $startedAt;

    private bool $hasOpened = false;

    /**
     * @param list<SharedSocket> $shares
     */
    public function __construct(
        private readonly ScriptProcess $process,
        private readonly ControlConnection $connection,
        private readonly array $shares,
        private readonly ClockInterface $clock,
    ) {
        $this->startedAt = $clock->now()->getTimestamp();
    }

    public function reload(): void
    {
        $this->connection->send(ControlMessage::Reload);
    }

    public function stop(): void
    {
        $this->connection->send(ControlMessage::Stop);
    }

    public function reap(): ?ChildExit
    {
        if ($this->process->isRunning()) {
            $this->followOpening();

            return null;
        }

        $exit = new ChildExit($this->process->exitCode());
        $this->awaitEnd();

        return $exit;
    }

    public function kill(): void
    {
        $this->process->kill();
    }

    public function awaitEnd(): void
    {
        $this->process->awaitEnd();
        $this->releaseShares();
        $this->connection->close();
    }

    private function followOpening(): void
    {
        if ($this->hasOpened) {
            return;
        }

        $this->hasOpened = $this->connection->hasReceived(ControlMessage::Opened);
        if ($this->hasOpened) {
            $this->releaseShares();
        } elseif ($this->clock->now()->getTimestamp() - $this->startedAt > self::OPEN_SECONDS) {
            $this->kill();
        }
    }

    private function releaseShares(): void
    {
        foreach ($this->shares as $share) {
            $share->release();
        }
    }
}
