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

namespace FreeDSx\Ldap\Server\System\Process\TaskSpawner;

use Closure;
use Fiber;
use FreeDSx\EventLoop\Channel;
use FreeDSx\EventLoop\EventLoop;
use FreeDSx\EventLoop\Exception\TaskNotStartedException as NoMemoryForTaskException;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Logging\TaskFailedReason;
use FreeDSx\Ldap\Server\System\Resources\SpareMemory;
use Throwable;

use function class_exists;
use function spl_object_id;

/**
 * Runs each task in a fiber of its own on an event loop.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class EventLoopTaskSpawner implements TaskSpawnerInterface
{
    /**
     * @var array<int, list<Closure(): void>> By the id of each task's fiber.
     */
    private array $endings = [];

    /**
     * @var list<Closure(): void>
     */
    private array $loopEndings = [];

    public function __construct(
        private readonly EventLoop $loop,
        private readonly EventLogger $events = new EventLogger(null),
        private readonly SpareMemory $spareMemory = new SpareMemory(),
    ) {
        // Refusing a task or recording its failure must not have to load a class once no descriptor is free.
        class_exists(NoMemoryForTaskException::class);
        class_exists(TaskNotStartedException::class);
        class_exists(TaskFailedReason::class);
    }

    /**
     * Runs the loop until its first task and every task spawned meanwhile have ended.
     *
     * @param Closure(): void $first
     * @throws Throwable when the first task throws it.
     */
    public function runLoop(Closure $first): void
    {
        try {
            $this->loop->run(fn() => $this->run($first));
        } finally {
            foreach ($this->loopEndings as $ending) {
                $ending();
            }
        }
    }

    /**
     * Runs something each time the loop has ended, whether or not a task failed.
     *
     * @param Closure(): void $ending
     */
    public function onLoopEnd(Closure $ending): void
    {
        $this->loopEndings[] = $ending;
    }

    /**
     * Lets the tasks that end the server use memory kept for the running ones.
     */
    public function useMemoryReserve(): void
    {
        $this->spareMemory->useReserve();
    }

    public function spawn(Closure $task): void
    {
        if (!$this->spareMemory->hasRoomForTask()) {
            throw new TaskNotStartedException('There is not enough memory left for another task.');
        }

        $this->start(fn() => $this->runAndRecord($task));
    }

    /**
     * Starts a task that waits for work until it is stopped, and does it as if each had a task of its own.
     *
     * @throws TaskNotStartedException when there is no memory for it.
     */
    public function spawnWaiting(): WaitingTask
    {
        $waiting = new WaitingTask($this->loop);
        $this->start(function () use ($waiting): void {
            while (($work = $waiting->next()) !== null) {
                $this->runAndRecord($work);
            }
        });

        return $waiting;
    }

    /**
     * Makes a channel for one of its tasks to wait on another.
     *
     * @return Channel<mixed>
     */
    public function channel(): Channel
    {
        return new Channel($this->loop);
    }

    /**
     * Whether the current fiber is one of its tasks and not a fiber of another library.
     */
    public function isInTask(): bool
    {
        return isset($this->endings[self::currentFiberId()]);
    }

    /**
     * Runs something as the current task ends, whether or not it failed.
     *
     * @param Closure(): void $ending
     */
    public function onEnd(Closure $ending): void
    {
        if (!$this->isInTask()) {
            throw new RuntimeException('Only a spawned task can have something run as it ends.');
        }

        $this->endings[self::currentFiberId()][] = $ending;
    }

    /**
     * @param Closure(): void $task
     */
    private function start(Closure $task): void
    {
        try {
            $this->loop->spawn($task);
        } catch (NoMemoryForTaskException $e) {
            throw new TaskNotStartedException(
                $e->getMessage(),
                previous: $e,
            );
        }
    }

    /**
     * @param Closure(): void $task
     */
    private function runAndRecord(Closure $task): void
    {
        try {
            $this->run($task);
        } catch (Throwable $e) {
            // An error that leaves its task would stop the loop with every other task.
            $this->events->record(
                ServerEvent::TaskFailed,
                [EventContext::REASON => TaskFailedReason::Error->value],
                cause: $e,
            );
        }
    }

    /**
     * @param Closure(): void $task
     */
    private function run(Closure $task): void
    {
        $id = self::currentFiberId();
        $this->endings[$id] = [];

        try {
            $task();
        } finally {
            $endings = $this->endings[$id];
            unset($this->endings[$id]);
            foreach ($endings as $ending) {
                $ending();
            }
        }
    }

    private static function currentFiberId(): int
    {
        $fiber = Fiber::getCurrent();

        return $fiber === null
            ? 0
            : spl_object_id($fiber);
    }
}
