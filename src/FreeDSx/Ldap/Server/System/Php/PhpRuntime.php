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

use function extension_loaded;
use function function_exists;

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
}
