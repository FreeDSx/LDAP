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

use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\WorkerBalance;
use FreeDSx\Socket\SocketInterface;
use FreeDSx\Socket\SocketServerInterface;

/**
 * A listener that the other processes of a pool go on using when this one closes it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SharedListener implements SocketServerInterface
{
    public function __construct(
        private SocketServerInterface $listener,
        private WorkerBalance $balance,
    ) {}

    public function awaitClient(float $timeout = -1.0): bool
    {
        return $this->listener->awaitClient($timeout);
    }

    public function accept(float $timeout = -1.0): ?SocketInterface
    {
        if (!$this->listener->awaitClient($timeout)) {
            return null;
        }
        $this->balance->awaitTurn();

        // Another process may have taken the client by now.
        return $this->listener->accept(0.0);
    }

    public function close(bool $shutdown = false): static
    {
        $this->listener->close(shutdown: false);

        return $this;
    }
}
