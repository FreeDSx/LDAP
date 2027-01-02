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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Signals;

use Closure;
use FreeDSx\Ldap\Server\Logging\EventContext;

use function pcntl_async_signals;
use function pcntl_signal;
use function pcntl_signal_dispatch;
use function pcntl_signal_get_handler;

use const SIGHUP;
use const SIGINT;
use const SIGQUIT;
use const SIGTERM;
use const SIGUSR1;
use const SIGUSR2;

/**
 * Stops on SIGINT, SIGTERM or SIGQUIT and reloads on SIGHUP.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PcntlServerSignals implements PoolSignalsInterface
{
    /**
     * @var array<int, callable|int> The handlers to put back by signal.
     */
    private array $replaced = [];

    private bool $wasAsynchronous = false;

    public function listen(
        Closure $onShutdown,
        Closure $onReload,
    ): void {
        // The event loop handles signals between tasks, and older PHP versions can drop asynchronous ones.
        $this->wasAsynchronous = pcntl_async_signals(false);
        foreach ([SIGINT, SIGTERM, SIGQUIT] as $signal) {
            $this->handle(
                $signal,
                static fn() => $onShutdown([EventContext::SIGNAL => $signal]),
            );
        }
        $this->handle(
            SIGHUP,
            static fn() => $onReload(),
        );
        // Unused here, and their default action would end the process.
        foreach ([SIGUSR1, SIGUSR2] as $signal) {
            $this->handle(
                $signal,
                static fn(): null => null,
            );
        }
    }

    public function dispatch(): void
    {
        pcntl_signal_dispatch();
    }

    public function endWait(): void {}

    public function restore(): void
    {
        foreach ($this->replaced as $signal => $handler) {
            pcntl_signal(
                $signal,
                $handler,
            );
        }
        $this->replaced = [];

        if ($this->wasAsynchronous) {
            pcntl_async_signals(true);
            // One still waiting would otherwise be handled only once another arrives.
            pcntl_signal_dispatch();
        }
    }

    private function handle(
        int $signal,
        Closure $handler,
    ): void {
        $this->replaced[$signal] = pcntl_signal_get_handler($signal);
        pcntl_signal(
            $signal,
            $handler,
        );
    }
}
