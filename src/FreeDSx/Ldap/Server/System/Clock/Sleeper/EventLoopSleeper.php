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

use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;

/**
 * Pauses only the current task of an event loop, or the process when no task runs.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class EventLoopSleeper implements YieldingSleeperInterface
{
    public function __construct(
        private readonly EventLoop $loop,
        private readonly EventLoopTaskSpawner $tasks,
        private readonly SleeperInterface $outsideTasks = new BlockingSleeper(),
    ) {}

    public function sleep(float $seconds): void
    {
        if ($seconds <= 0.0) {
            return;
        }
        // The directory is prepared before the loop runs.
        if (!$this->tasks->isInTask()) {
            $this->outsideTasks->sleep($seconds);

            return;
        }

        $this->loop->sleep($seconds);
    }

    public function yield(): void
    {
        if ($this->tasks->isInTask()) {
            $this->loop->sleep(0.0);
        }
    }
}
