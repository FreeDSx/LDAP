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

use function spl_object_id;

/**
 * Gives each task of an event loop a connection of its own, released once the task ends.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class FiberPdoConnectionProvider implements PdoConnectionProviderInterface
{
    private readonly SharedPdoConnectionProvider $outsideTasks;

    /**
     * @var array<int, SharedPdoConnectionProvider> The connection of each task by the id of its fiber.
     */
    private array $byTask = [];

    /**
     * @var list<Closure(PDO): void>
     */
    private array $releaseListeners = [];

    /**
     * @param PDO $initial Serves whatever runs before the loop does.
     * @param Closure(): PDO $open
     */
    public function __construct(
        PDO $initial,
        private readonly Closure $open,
        private readonly EventLoopTaskSpawner $tasks,
    ) {
        $this->outsideTasks = new SharedPdoConnectionProvider(
            $initial,
            $open,
        );
    }

    public function get(): PDO
    {
        return $this->current()->get();
    }

    public function txState(): PdoTxState
    {
        return $this->current()->txState();
    }

    public function onConnectionReleased(Closure $listener): void
    {
        $this->releaseListeners[] = $listener;

        $this->outsideTasks->onConnectionReleased($listener);
        foreach ($this->byTask as $connection) {
            $connection->onConnectionReleased($listener);
        }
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

    private function current(): SharedPdoConnectionProvider
    {
        $fiber = Fiber::getCurrent();
        if ($fiber === null || !$this->tasks->isInTask()) {
            return $this->outsideTasks;
        }

        $id = spl_object_id($fiber);

        return $this->byTask[$id] ?? $this->startFor($id);
    }

    private function startFor(int $id): SharedPdoConnectionProvider
    {
        $this->tasks->onEnd(function () use ($id): void {
            $connection = $this->byTask[$id];
            unset($this->byTask[$id]);
            $connection->reset();
        });

        $connection = new SharedPdoConnectionProvider(
            null,
            $this->open,
        );
        foreach ($this->releaseListeners as $listener) {
            $connection->onConnectionReleased($listener);
        }

        return $this->byTask[$id] = $connection;
    }
}
