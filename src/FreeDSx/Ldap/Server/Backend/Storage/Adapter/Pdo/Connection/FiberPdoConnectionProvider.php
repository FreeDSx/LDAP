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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection;

use Closure;
use Fiber;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use PDO;

use function array_key_exists;
use function spl_object_id;

/**
 * Lends each task of an event loop a connection until the task releases it or ends.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class FiberPdoConnectionProvider implements PdoConnectionProviderInterface
{
    /**
     * @var array<int, ?SharedPdoConnectionProvider> By the id of each task's fiber, null while the task holds none.
     */
    private array $byTask = [];

    /**
     * @param SharedPdoConnectionProvider $outsideTasks Serves whatever runs before the loop does.
     */
    public function __construct(
        private readonly SharedPdoConnectionProvider $outsideTasks,
        private readonly PdoConnectionPool $pool,
        private readonly EventLoopTaskSpawner $tasks,
    ) {}

    public function get(): PDO
    {
        return $this->current()->get();
    }

    public function txState(): PdoTxState
    {
        return $this->current()->txState();
    }

    public function onConnectionClosed(Closure $listener): void
    {
        $this->outsideTasks->onConnectionClosed($listener);
        $this->pool->onConnectionClosed($listener);
    }

    public function reset(): void
    {
        $this->current()->reset();
    }

    public function discard(): void
    {
        $this->current()->discard();
    }

    public function apart(Closure $read): mixed
    {
        return $this->current()->apart($read);
    }

    public function release(): void
    {
        $id = $this->taskId();

        if ($id !== null) {
            $this->releaseFrom($id);
        }
    }

    private function current(): SharedPdoConnectionProvider
    {
        $id = $this->taskId();

        if ($id === null) {
            return $this->outsideTasks;
        }

        return $this->byTask[$id] ?? $this->lendTo($id);
    }

    private function lendTo(int $id): SharedPdoConnectionProvider
    {
        if (!array_key_exists($id, $this->byTask)) {
            $this->tasks->onEnd(function () use ($id): void {
                $this->releaseFrom($id);
                unset($this->byTask[$id]);
            });
        }

        return $this->byTask[$id] = $this->pool->take();
    }

    private function releaseFrom(int $id): void
    {
        $connection = $this->byTask[$id] ?? null;

        if ($connection === null) {
            return;
        }

        $this->byTask[$id] = null;
        $this->pool->release($connection);
    }

    /**
     * Null outside of the event loop's own tasks.
     */
    private function taskId(): ?int
    {
        $fiber = Fiber::getCurrent();

        return $fiber !== null && $this->tasks->isInTask()
            ? spl_object_id($fiber)
            : null;
    }
}
