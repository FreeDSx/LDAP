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

use function sapi_windows_set_ctrl_handler;

use const PHP_WINDOWS_EVENT_CTRL_BREAK;
use const PHP_WINDOWS_EVENT_CTRL_C;

/**
 * Stops on Ctrl+C and reloads on Ctrl+Break in a Windows console.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class WindowsServerSignals implements PoolSignalsInterface
{
    /**
     * @var ?Closure(int): void
     */
    private ?Closure $handler = null;

    public function listen(
        Closure $onShutdown,
        Closure $onReload,
    ): void {
        $this->handler = static function (int $event) use ($onShutdown, $onReload): void {
            match ($event) {
                PHP_WINDOWS_EVENT_CTRL_C => $onShutdown([EventContext::REASON => 'ctrl_c']),
                PHP_WINDOWS_EVENT_CTRL_BREAK => $onReload(),
                default => null,
            };
        };
        sapi_windows_set_ctrl_handler($this->handler);
    }

    /**
     * PHP calls the handler by itself.
     */
    public function dispatch(): void {}

    public function endWait(): void {}

    public function restore(): void
    {
        if ($this->handler === null) {
            return;
        }

        sapi_windows_set_ctrl_handler(
            $this->handler,
            false,
        );
        # PHP keeps hold of a handler that was removed until it is told to have none.
        sapi_windows_set_ctrl_handler(
            null,
            false,
        );
        $this->handler = null;
    }
}
