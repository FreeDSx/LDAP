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
use Throwable;

/**
 * Runs a startup task inside a coroutine, as a Swoole runner's storage can only be reached from one.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class CoroutineStartupTaskRunner implements StartupTaskRunnerInterface
{
    public function run(Closure $task): void
    {
        // A caller already in a coroutine cannot start a second scheduler.
        if (Coroutine::getCid() > 0) {
            $task();

            return;
        }

        // An exception thrown inside the scheduler is fatal; it is carried out and rethrown here instead.
        $failure = null;
        Coroutine\run(static function () use ($task, &$failure): void {
            try {
                $task();
            } catch (Throwable $e) {
                $failure = $e;
            }
        });

        if ($failure !== null) {
            throw $failure;
        }
    }
}
