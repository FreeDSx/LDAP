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

namespace FreeDSx\Ldap\Server\ServerRunner\Swoole;

use Swoole\Coroutine;
use Swoole\Runtime;

use const SWOOLE_HOOK_ALL;
use const SWOOLE_HOOK_FILE;
use const SWOOLE_HOOK_STDIO;

/**
 * Enables the coroutine hooks and stack size a Swoole server process runs under.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class CoroutineHooks
{
    /**
     * About ten times the deepest use measured, as the 2 MiB default can stay resident for each connection.
     */
    private const STACK_BYTES = 262_144;

    /**
     * Leaves local file and stdio calls unhooked, as a local write takes microseconds while a hooked one waits a whole event loop round.
     */
    public static function enable(): void
    {
        self::limitStackSize();
        Runtime::enableCoroutine(SWOOLE_HOOK_ALL & ~SWOOLE_HOOK_FILE & ~SWOOLE_HOOK_STDIO);
    }

    private static function limitStackSize(): void
    {
        $options = Coroutine::getOptions() ?? [];

        if (isset($options['c_stack_size']) || isset($options['stack_size'])) {
            return;
        }

        Coroutine::set(['c_stack_size' => self::STACK_BYTES]);
    }
}
