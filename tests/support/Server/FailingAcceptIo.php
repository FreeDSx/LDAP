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

namespace Tests\Support\FreeDSx\Ldap\Server;

use FreeDSx\Socket\Datagram\Datagram;
use FreeDSx\Socket\Exception\AcceptException;
use FreeDSx\Socket\Io\ConnectionIoInterface;
use FreeDSx\Socket\Io\IoInterface;
use FreeDSx\Socket\SocketOptionsInterface;

/**
 * Fails the first accepts of a waiting client, leaving the client queued as a real failure does.
 *
 * Functions that wait are left unimported, since the JIT can bind an imported one before something else may hook it (such as Swoole).
 */
final class FailingAcceptIo implements IoInterface
{
    private const MICROSECONDS_PER_SECOND = 1_000_000;

    public function __construct(
        private readonly IoInterface $io,
        private int $failingAccepts,
    ) {}

    public function connect(
        string $host,
        SocketOptionsInterface $options,
        $context,
    ) {
        return $this->io->connect(
            $host,
            $options,
            $context,
        );
    }

    public function prepareListener(
        $listener,
        SocketOptionsInterface $options,
    ): void {
        $this->io->prepareListener(
            $listener,
            $options,
        );
    }

    public function awaitClient(
        $listener,
        ?float $timeout,
    ): bool {
        return $this->io->awaitClient(
            $listener,
            $timeout,
        );
    }

    public function accept(
        $listener,
        ?float $timeout,
    ) {
        if ($this->failingAccepts === 0) {
            return $this->io->accept(
                $listener,
                $timeout,
            );
        }

        if (!$this->isClientWaiting($listener, $timeout)) {
            return null;
        }
        $this->failingAccepts--;

        throw new AcceptException('Unable to accept a waiting client: a scripted failure');
    }

    public function receive(
        $listener,
        ?float $timeout,
        int $length,
    ): ?Datagram {
        return $this->io->receive(
            $listener,
            $timeout,
            $length,
        );
    }

    public function closeListener(
        $listener,
        bool $shutdown,
    ): void {
        $this->io->closeListener(
            $listener,
            $shutdown,
        );
    }

    public function attach(
        $stream,
        SocketOptionsInterface $options,
    ): ConnectionIoInterface {
        return $this->io->attach(
            $stream,
            $options,
        );
    }

    /**
     * @param resource $listener
     */
    private function isClientWaiting(
        $listener,
        ?float $timeout,
    ): bool {
        $read = [$listener];
        $write = null;
        $except = null;

        return @stream_select(
            $read,
            $write,
            $except,
            $timeout === null ? null : (int) $timeout,
            $timeout === null ? null : (int) (($timeout - (int) $timeout) * self::MICROSECONDS_PER_SECOND),
        ) > 0;
    }
}
