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

namespace FreeDSx\Ldap\Server\System\Php;

use function defined;
use function extension_loaded;
use function function_exists;

use const PHP_OS_FAMILY;

/**
 * What the running PHP provides.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PhpRuntime
{
    public function hasExtension(string $name): bool
    {
        return extension_loaded($name);
    }

    /**
     * Whether the function exists, and is not disabled in the configuration.
     */
    public function hasFunction(string $name): bool
    {
        return function_exists($name);
    }

    public function isWindows(): bool
    {
        return PHP_OS_FAMILY === 'Windows';
    }

    /**
     * Whether PHP can receive the events of a Windows console, such as Ctrl+C.
     */
    public function receivesConsoleEvents(): bool
    {
        return defined('PHP_WINDOWS_EVENT_CTRL_C');
    }
}
