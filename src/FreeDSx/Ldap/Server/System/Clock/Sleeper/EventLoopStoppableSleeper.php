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

namespace FreeDSx\Ldap\Server\System\Clock\Sleeper;

use FreeDSx\EventLoop\Channel;
use FreeDSx\EventLoop\EventLoop;
use FreeDSx\EventLoop\Exception\ChannelClosedException;
use FreeDSx\EventLoop\Exception\TimeoutException;

/**
 * Pauses any number of tasks of an event loop until their time is over or a stop wakes them all.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class EventLoopStoppableSleeper implements StoppableSleeperInterface
{
    /**
     * @var Channel<never>
     */
    private readonly Channel $stop;

    public function __construct(EventLoop $loop)
    {
        $this->stop = new Channel($loop);
    }

    public function sleep(float $seconds): void
    {
        if ($seconds <= 0.0) {
            return;
        }

        try {
            $this->stop->pop($seconds);
        } catch (TimeoutException|ChannelClosedException) {
            // Both end the sleep.
        }
    }

    public function stop(): void
    {
        $this->stop->close();
    }
}
