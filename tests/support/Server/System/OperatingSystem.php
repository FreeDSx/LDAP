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

namespace Tests\Support\FreeDSx\Ldap\Server\System;

use FreeDSx\Ldap\Server\System\Php\PhpRuntime;

/**
 * The operating system the tests run on.
 */
final class OperatingSystem
{
    public static function isWindows(): bool
    {
        return (new PhpRuntime())->isWindows();
    }
}
