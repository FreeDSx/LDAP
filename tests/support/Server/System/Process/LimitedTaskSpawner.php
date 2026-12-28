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

namespace Tests\Support\FreeDSx\Ldap\Server\System\Process;

use Closure;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\TaskNotStartedException;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\TaskSpawnerInterface;

/**
 * Test spawner that has memory for the given number of tasks, and again after the given number of refusals.
 */
final class LimitedTaskSpawner implements TaskSpawnerInterface
{
    public function __construct(
        private readonly TaskSpawnerInterface $spawner,
        private int $tasks,
        private int $refusals = PHP_INT_MAX,
    ) {}

    public function spawn(Closure $task): void
    {
        $this->tasks--;
        if ($this->tasks < 0 && $this->refusals > 0) {
            $this->refusals--;

            throw new TaskNotStartedException('There is no memory for another task.');
        }

        $this->spawner->spawn($task);
    }
}
