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
use FreeDSx\Ldap\Exception\ForkFailedException;
use FreeDSx\Ldap\Server\System\Process\Child\ChildForker;

/**
 * Starts no process and hands the parent side a pid no process can have, so the child reads as already exited.
 */
final class UnforkedChildForker extends ChildForker
{
    public const PID = 2147483646;

    public int $starts = 0;

    /**
     * @param int $failingStarts How many of the first starts fail as a fork would.
     */
    public function __construct(private int $failingStarts = 0) {}

    public function start(
        Closure $inChild,
        Closure $track,
        Closure $inParent,
    ): void {
        if ($this->failingStarts > 0) {
            $this->failingStarts--;

            throw new ForkFailedException('Unable to fork a child process: a scripted failure');
        }

        $this->starts++;
        $track(self::PID);
        $inParent(self::PID);
    }
}
