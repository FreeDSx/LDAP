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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Forked;

use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\PoolProcesses;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\ProcessStarterInterface;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\RunningProcessInterface;
use FreeDSx\Ldap\Server\System\Process\Child\ChildForker;
use FreeDSx\Socket\SocketServerInterface;

/**
 * Forks the processes of a pool.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ForkedProcessStarter implements ProcessStarterInterface
{
    public function __construct(
        private PoolProcesses $processes,
        private ChildForker $forker,
    ) {}

    public function start(
        int $id,
        SocketServerInterface $listener,
        bool $replacesLost,
    ): RunningProcessInterface {
        $child = $this->forker->start(
            $this->processes->name($id),
            fn(): never => exit($this->processes->run(
                $id,
                $listener,
                $replacesLost,
            )),
        );

        return new ForkedProcess($child);
    }
}
