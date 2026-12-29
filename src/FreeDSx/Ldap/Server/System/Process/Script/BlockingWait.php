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

namespace FreeDSx\Ldap\Server\System\Process\Script;

use function is_resource;
use function stream_select;

/**
 * Holds up this process and all of its tasks for a moment, for a script that answers sooner than they would let it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class BlockingWait
{
    /**
     * @param resource $connection The connection to the script.
     * @param int $maxMicroseconds Zero to never wait.
     */
    public function __construct(
        private $connection,
        private readonly int $maxMicroseconds,
    ) {}

    /**
     * Returns once the script has sent something, or sooner when it cannot wait.
     */
    public function forOutput(): void
    {
        if ($this->maxMicroseconds === 0 || !is_resource($this->connection)) {
            return;
        }

        $read = [$this->connection];
        $write = null;
        $except = null;
        // Fails for a signal, or for a descriptor beyond what the system call takes.
        @stream_select(
            $read,
            $write,
            $except,
            0,
            $this->maxMicroseconds,
        );
    }
}
