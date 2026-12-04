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

namespace FreeDSx\Ldap\Server\Initialization\TaskRunner;

use Closure;
use Swoole\Coroutine;

/**
 * Runs a startup task inside a coroutine, as a Swoole runner's storage can only be reached from one.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class CoroutineStartupTaskRunner implements StartupTaskRunnerInterface
{
    public function run(Closure $task): void
    {
        Coroutine\run($task);
    }
}
