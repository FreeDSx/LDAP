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

namespace FreeDSx\Ldap\Server\System\Process\Signals;

use FreeDSx\Ldap\Server\System\Php\PhpRuntime;

use function pcntl_signal;
use function sapi_windows_set_ctrl_handler;

use const SIG_IGN;
use const SIGHUP;
use const SIGINT;
use const SIGQUIT;
use const SIGTERM;
use const SIGUSR1;
use const SIGUSR2;

/**
 * Keeps a process running through the signals and console events meant for the server that started it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class IgnoredSignals
{
    public function __construct(private PhpRuntime $php = new PhpRuntime()) {}

    public function install(): void
    {
        if ($this->php->receivesConsoleEvents()) {
            sapi_windows_set_ctrl_handler(static fn(int $event): null => null);

            return;
        }
        // Some systems disable this function while the extension is there.
        if (!$this->php->hasFunction('pcntl_signal')) {
            return;
        }

        foreach ([SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGUSR1, SIGUSR2] as $signal) {
            pcntl_signal(
                $signal,
                SIG_IGN,
            );
        }
    }
}
