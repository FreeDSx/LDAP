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

/**
 * Runs a startup task inline, for a runner whose storage is reachable without a coroutine.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class BlockingStartupTaskRunner implements StartupTaskRunnerInterface
{
    public function run(Closure $task): mixed
    {
        return $task();
    }
}
