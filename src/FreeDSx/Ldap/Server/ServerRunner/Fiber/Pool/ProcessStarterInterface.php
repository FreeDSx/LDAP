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

use FreeDSx\Ldap\Exception\ForkFailedException;
use FreeDSx\Socket\SocketServerInterface;

/**
 * Starts the processes of a pool.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface ProcessStarterInterface
{
    /**
     * What a process ends with once it has reported an error.
     */
    public const REPORTED_ERROR_EXIT_CODE = 1;

    /**
     * @param int $id The place in the pool that the process takes.
     * @param SocketServerInterface $listener Shared with the other processes of the pool.
     * @param bool $replacesLost Whether the process it replaces ended unexpectedly.
     * @throws ForkFailedException
     */
    public function start(
        int $id,
        SocketServerInterface $listener,
        bool $replacesLost,
    ): RunningProcessInterface;
}
