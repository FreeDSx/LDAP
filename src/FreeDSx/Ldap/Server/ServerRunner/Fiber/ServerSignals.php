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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber;

use Closure;
use FreeDSx\EventLoop\Exception\EventLoopException;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\TaskSpawnerInterface;

use function extension_loaded;
use function pcntl_async_signals;
use function pcntl_signal;
use function pcntl_signal_get_handler;

use const SIGHUP;
use const SIGINT;
use const SIGQUIT;
use const SIGTERM;
use const SIGUSR1;
use const SIGUSR2;

/**
 * Acts on each signal in a task of its own since the handler of a signal cannot wait.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ServerSignals
{
    /**
     * @var array<int, callable|int> The handlers to put back by signal.
     */
    private array $replaced = [];

    public function __construct(private readonly TaskSpawnerInterface $tasks) {}

    /**
     * Without the extension a signal keeps its default action of ending the process at once.
     *
     * @param Closure(int): void $onShutdown Given the signal.
     * @param Closure(): void $onReload
     */
    public function listen(
        Closure $onShutdown,
        Closure $onReload,
    ): void {
        if (!extension_loaded('pcntl')) {
            return;
        }

        pcntl_async_signals(true);
        foreach ([SIGINT, SIGTERM, SIGQUIT] as $signal) {
            $this->handle(
                $signal,
                static fn() => $onShutdown($signal),
            );
        }
        $this->handle(
            SIGHUP,
            $onReload,
        );
        // Unused here, and their default action would end the process.
        foreach ([SIGUSR1, SIGUSR2] as $signal) {
            $this->handle(
                $signal,
                static fn(): null => null,
            );
        }
    }

    public function restore(): void
    {
        foreach ($this->replaced as $signal => $handler) {
            pcntl_signal(
                $signal,
                $handler,
            );
        }
        $this->replaced = [];
    }

    private function handle(
        int $signal,
        Closure $task,
    ): void {
        $this->replaced[$signal] = pcntl_signal_get_handler($signal);
        pcntl_signal(
            $signal,
            function () use ($task): void {
                try {
                    $this->tasks->spawn($task);
                } catch (EventLoopException) {
                    // The server has just ended.
                }
            },
        );
    }
}
