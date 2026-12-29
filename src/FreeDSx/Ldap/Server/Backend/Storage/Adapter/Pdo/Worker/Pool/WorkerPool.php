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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool;

use FreeDSx\EventLoop\Channel;
use FreeDSx\EventLoop\EventLoop;
use FreeDSx\EventLoop\Exception\TimeoutException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\QueryException;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;

use function abs;
use function array_filter;
use function array_key_first;
use function array_pop;
use function array_shift;
use function array_values;
use function count;
use function spl_object_id;

/**
 * Lends out query workers, and keeps only as many as are used.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class WorkerPool
{
    /**
     * A worker is often released sooner than another one would start.
     */
    private const GROWTH_WAIT_SECONDS = 0.01;

    private const MAX_IDLE_SECONDS = 60;

    /**
     * Well below the time after which a database server drops an idle connection.
     */
    private const MAX_IDLE_CONNECTION_SECONDS = 10;

    /**
     * @var array<int, Worker> By object id.
     */
    private array $lent = [];

    /**
     * @var list<array{Worker, int}> Each with the time it was released, the oldest first.
     */
    private array $idle = [];

    /**
     * @var list<Worker> Told to end but possibly still running.
     */
    private array $ending = [];

    /**
     * @var array<int, Channel<?Worker>> One for each waiting caller, the first to wait first.
     */
    private array $waiting = [];

    private int $lastWait = 0;

    /**
     * @param int $maxWorkers At least one.
     */
    public function __construct(
        private readonly WorkerStarter $starter,
        private readonly EventLoop $loop,
        private readonly ClockInterface $clock,
        private readonly int $maxWorkers,
    ) {}

    /**
     * Waits for a worker while as many as allowed are in use.
     *
     * @throws QueryException when a worker cannot be started.
     */
    public function take(): Worker
    {
        $this->endUnused();

        return $this->takeIdle()
            ?? ($this->lent === []
                ? $this->start()
                : $this->awaitWorker());
    }

    /**
     * Hands the worker to whoever has waited the longest, without ever waiting itself.
     */
    public function release(Worker $worker): void
    {
        if (!$worker->isUsable()) {
            unset($this->lent[spl_object_id($worker)]);
            $worker->kill();
            $this->ending[] = $worker;
            // Someone waiting may start another one in its place.
            $this->handOver(null);

            return;
        }
        if ($this->handOver($worker)) {
            return;
        }

        unset($this->lent[spl_object_id($worker)]);
        $this->idle[] = [
            $worker,
            $this->now(),
        ];
    }

    /**
     * Has every unused worker open a new connection to the database for its next statement.
     */
    public function disconnectIdle(): void
    {
        foreach ($this->idle as [$worker]) {
            $worker->disconnect();
        }
    }

    /**
     * Ends every worker and returns once their processes have ended.
     */
    public function stop(): void
    {
        foreach ($this->idle as [$worker]) {
            $worker->end();
            $this->ending[] = $worker;
        }
        foreach ($this->lent as $worker) {
            $worker->kill();
            $this->ending[] = $worker;
        }
        $this->idle = [];
        $this->lent = [];

        foreach ($this->ending as $worker) {
            $worker->awaitEnd();
        }
        $this->ending = [];
    }

    /**
     * The worker released last most likely still has the statement prepared.
     */
    private function takeIdle(): ?Worker
    {
        while (($latest = array_pop($this->idle)) !== null) {
            [$worker, $releasedAt] = $latest;
            if ($this->isPast($releasedAt, self::MAX_IDLE_CONNECTION_SECONDS)) {
                $worker->disconnect();
            }
            if ($worker->isUsable() && !$worker->hasEnded()) {
                return $this->lend($worker);
            }
            $worker->end();
            $this->ending[] = $worker;
        }

        return null;
    }

    /**
     * @throws QueryException when a worker cannot be started.
     */
    private function awaitWorker(): Worker
    {
        $isRefused = false;

        while (true) {
            $worker = $this->awaitRelease($this->mayGrow() && !$isRefused
                ? self::GROWTH_WAIT_SECONDS
                : null);
            if ($worker !== null) {
                return $worker;
            }
            if (!$this->mayGrow()) {
                continue;
            }

            try {
                return $this->start();
            } catch (QueryException $e) {
                if ($this->lent === []) {
                    throw $e;
                }
                // One that is in use is released sooner or later.
                $isRefused = true;
            }
        }
    }

    /**
     * @return ?Worker null when none was released in time, or when one that ended leaves room for another.
     */
    private function awaitRelease(?float $timeout): ?Worker
    {
        /** @var Channel<?Worker> $released */
        $released = new Channel($this->loop);
        $wait = ++$this->lastWait;
        $this->waiting[$wait] = $released;

        try {
            return $released->pop($timeout);
        } catch (TimeoutException) {
            // One can still be handed over between the end of the wait and this task's turn.
            return $released->isEmpty()
                ? null
                : $released->pop();
        } finally {
            unset($this->waiting[$wait]);
        }
    }

    /**
     * Wakes whoever has waited the longest, and returns false when nobody waits.
     */
    private function handOver(?Worker $worker): bool
    {
        $next = array_key_first($this->waiting);
        if ($next === null) {
            return false;
        }

        $waiting = $this->waiting[$next];
        unset($this->waiting[$next]);
        $waiting->push($worker);

        return true;
    }

    /**
     * @throws QueryException when a worker cannot be started.
     */
    private function start(): Worker
    {
        try {
            return $this->lend($this->starter->start());
        } catch (QueryException $e) {
            // The others who wait would never wake up without a worker left to be released.
            if ($this->lent === []) {
                $this->handOver(null);
            }

            throw $e;
        }
    }

    private function lend(Worker $worker): Worker
    {
        return $this->lent[spl_object_id($worker)] = $worker;
    }

    private function mayGrow(): bool
    {
        return count($this->lent) + count($this->idle) < $this->maxWorkers;
    }

    private function endUnused(): void
    {
        if ($this->ending !== []) {
            $this->ending = array_values(array_filter(
                $this->ending,
                static fn(Worker $worker): bool => !$worker->hasEnded(),
            ));
        }

        while ($this->idle !== [] && $this->isPast($this->idle[0][1], self::MAX_IDLE_SECONDS)) {
            [$unused] = array_shift($this->idle);
            $unused->end();
            $this->ending[] = $unused;
        }
    }

    /**
     * A clock set back must not keep a worker for longer.
     */
    private function isPast(
        int $since,
        int $seconds,
    ): bool {
        return abs($this->now() - $since) >= $seconds;
    }

    private function now(): int
    {
        return $this->clock
            ->now()
            ->getTimestamp();
    }
}
