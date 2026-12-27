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
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\TaskSpawnerInterface;
use Swoole\Coroutine;

/**
 * Test spawner that starts each task only once its caller waits.
 */
final class LateTaskSpawner implements TaskSpawnerInterface
{
    public function spawn(Closure $task): void
    {
        Coroutine::create(static function () use ($task): void {
            Coroutine::sleep(0.001);
            $task();
        });
    }
}
