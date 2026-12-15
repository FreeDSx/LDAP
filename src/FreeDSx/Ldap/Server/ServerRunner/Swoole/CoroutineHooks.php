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

use Swoole\Runtime;

use const SWOOLE_HOOK_ALL;
use const SWOOLE_HOOK_FILE;
use const SWOOLE_HOOK_STDIO;

/**
 * Enables the coroutine hooks a Swoole server process runs under.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class CoroutineHooks
{
    /**
     * Leaves local file and stdio calls unhooked, as a local write takes microseconds while a hooked one waits a whole event loop round.
     */
    public static function enable(): void
    {
        Runtime::enableCoroutine(SWOOLE_HOOK_ALL & ~SWOOLE_HOOK_FILE & ~SWOOLE_HOOK_STDIO);
    }
}
