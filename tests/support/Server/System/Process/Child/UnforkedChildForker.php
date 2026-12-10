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

namespace Tests\Support\FreeDSx\Ldap\Server\System\Process\Child;

use Closure;
use FreeDSx\Ldap\Server\System\Process\Child\ChildForker;

/**
 * Starts no process and hands the parent side a pid no process can have, so the child reads as already exited.
 */
final class UnforkedChildForker extends ChildForker
{
    public const PID = 2147483646;

    public function start(
        Closure $inChild,
        Closure $track,
        Closure $inParent,
    ): void {
        $track(self::PID);
        $inParent(self::PID);
    }
}
