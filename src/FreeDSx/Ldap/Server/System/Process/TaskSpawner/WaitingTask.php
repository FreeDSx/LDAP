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
use FreeDSx\EventLoop\Channel;
use FreeDSx\EventLoop\EventLoop;
use FreeDSx\EventLoop\Exception\ChannelClosedException;
use SplQueue;

/**
 * Hands work to a task started ahead of it, for when there may be no memory to start another.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class WaitingTask
{
    /**
     * @var SplQueue<Closure(): void>
     */
    private readonly SplQueue $work;

    /**
     * @var Channel<never>
     */
    private Channel $wakeup;

    private bool $isStopped = false;

    public function __construct(private readonly EventLoop $loop)
    {
        $this->work = new SplQueue();
        $this->wakeup = new Channel($loop);
    }

    /**
     * Has the task do this after any earlier work, and is safe to call from a signal handler.
     *
     * @param Closure(): void $work
     */
    public function run(Closure $work): void
    {
        $this->work->enqueue($work);
        $this->wakeup->close();
    }

    /**
     * Ends the task once it has done the work it already has.
     */
    public function stop(): void
    {
        $this->isStopped = true;
        $this->wakeup->close();
    }

    /**
     * Waits for work, and only the task itself may call it.
     *
     * @return ?Closure(): void null once stopped.
     */
    public function next(): ?Closure
    {
        while ($this->work->isEmpty()) {
            if ($this->isStopped) {
                return null;
            }

            $this->waitToBeWoken();
        }

        return $this->work->dequeue();
    }

    private function waitToBeWoken(): void
    {
        try {
            $this->wakeup->pop();
        } catch (ChannelClosedException) {
            // Closing is the one way to wake a task that is safe in a signal handler.
            $this->wakeup = new Channel($this->loop);
        }
    }
}
