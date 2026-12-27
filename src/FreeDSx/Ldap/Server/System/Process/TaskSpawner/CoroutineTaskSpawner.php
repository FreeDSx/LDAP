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
use Swoole\Coroutine;

/**
 * Runs each task in a coroutine of its own.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class CoroutineTaskSpawner implements TaskSpawnerInterface
{
    public function spawn(Closure $task): void
    {
        Coroutine::create($task);
    }
}
