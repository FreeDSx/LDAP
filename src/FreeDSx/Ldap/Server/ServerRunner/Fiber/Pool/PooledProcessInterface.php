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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool;

use FreeDSx\Socket\SocketServerInterface;

/**
 * What a process of a pool does after it was forked.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface PooledProcessInterface
{
    /**
     * What the process is called in a list of processes.
     */
    public function name(int $id): string;

    /**
     * Returns once the process should end, and starts with its signals held until it listens for them.
     *
     * @param SocketServerInterface $listener Shared with the other processes of the pool.
     * @param bool $replacesLost Whether the process it replaces ended unexpectedly.
     */
    public function run(
        int $id,
        SocketServerInterface $listener,
        bool $replacesLost,
    ): void;
}
