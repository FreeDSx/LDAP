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

use FreeDSx\Ldap\Server\Initialization\ServerInitialization;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\PoolProcesses;
use FreeDSx\Ldap\Server\SocketServerFactory;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\System\Files\SharedFile;
use FreeDSx\Socket\Exception\ConnectionException;
use FreeDSx\Socket\SocketServerInterface;

/**
 * Does the work of one process of a pool, in the process that the pool started for it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class StartedWorker
{
    public function __construct(
        private WorkerTask $task,
        private ControlConnection $pool,
        private ServerInitialization $initialization,
        private SocketServerFactory $listeners,
        private SharedFile $acceptLock,
        private SleeperInterface $sleeper,
        private PoolProcesses $processes,
    ) {}

    /**
     * @return int The exit code for the process.
     * @throws ConnectionException when the listener is not shared with this process
     */
    public function run(): int
    {
        $this->initialization->startWorker();

        try {
            $listener = $this->openListener();
        } catch (ConnectionException $e) {
            // A pool that stops closes its listener without waiting for this process to open it.
            return $this->pool->hasReceived(ControlMessage::Stop)
                ? 0
                : throw $e;
        }
        $this->pool->send(ControlMessage::Opened);

        return $this->processes->run(
            $this->task->id,
            $listener,
            $this->task->replacesLost,
        );
    }

    /**
     * @throws ConnectionException
     */
    private function openListener(): SocketServerInterface
    {
        return new LockedListener(
            $this->listeners->openShared($this->task->listener),
            $this->acceptLock,
            $this->sleeper,
        );
    }
}
