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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Started;

use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\System\Files\SharedFile;
use FreeDSx\Socket\SocketInterface;
use FreeDSx\Socket\SocketServerInterface;

/**
 * A listener that one process at a time accepts from (Windows blocks a process whose client another one took).
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class LockedListener implements SocketServerInterface
{
    private const RETRY_SECONDS = 0.0005;

    public function __construct(
        private SocketServerInterface $listener,
        private SharedFile $lock,
        private SleeperInterface $sleeper,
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
        if (!$this->lock->tryLock()) {
            $this->sleeper->sleep(self::RETRY_SECONDS);

            return null;
        }

        try {
            return $this->listener->accept(0.0);
        } finally {
            $this->lock->unlock();
        }
    }

    public function close(bool $shutdown = false): static
    {
        $this->listener->close(shutdown: false);

        return $this;
    }
}
