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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection;

use Closure;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use PDO;

use function abs;
use function array_pop;
use function array_shift;
use function count;

/**
 * Lends out connections and keeps a few of them open for the next caller once released.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PdoConnectionPool
{
    private const MAX_IDLE = 16;

    /**
     * Well below the time after which a database server is set up to drop an idle connection.
     */
    private const MAX_IDLE_SECONDS = 10;

    /**
     * @var list<array{SharedPdoConnectionProvider, int}> Each with the time it was released, the oldest first.
     */
    private array $idle = [];

    /**
     * @var list<Closure(PDO): void>
     */
    private array $closeListeners = [];

    /**
     * @param Closure(): PDO $open
     */
    public function __construct(
        private readonly Closure $open,
        private readonly ClockInterface $clock,
    ) {}

    /**
     * The connection released last still holds the statements used most recently.
     */
    public function take(): SharedPdoConnectionProvider
    {
        $this->closeExpired();
        $latest = array_pop($this->idle);

        return $latest === null
            ? $this->connect()
            : $latest[0];
    }

    public function release(SharedPdoConnectionProvider $connection): void
    {
        $this->closeExpired();

        if (!$connection->txState()->isReusable() || count($this->idle) >= self::MAX_IDLE) {
            $connection->reset();

            return;
        }

        $this->idle[] = [
            $connection,
            $this->now(),
        ];
    }

    /**
     * @param Closure(PDO): void $listener
     */
    public function onConnectionClosed(Closure $listener): void
    {
        $this->closeListeners[] = $listener;
    }

    private function connect(): SharedPdoConnectionProvider
    {
        $connection = new SharedPdoConnectionProvider(
            null,
            $this->open,
        );
        $connection->onConnectionClosed($this->closed(...));

        return $connection;
    }

    private function closed(PDO $pdo): void
    {
        foreach ($this->closeListeners as $listener) {
            $listener($pdo);
        }
    }

    private function closeExpired(): void
    {
        while ($this->isOldestExpired()) {
            [$expired] = array_shift($this->idle);
            $expired->reset();
        }
    }

    /**
     * @phpstan-assert-if-true non-empty-list<array{SharedPdoConnectionProvider, int}> $this->idle
     */
    private function isOldestExpired(): bool
    {
        // A clock set back must not keep a connection for longer.
        return $this->idle !== []
            && abs($this->now() - $this->idle[0][1]) >= self::MAX_IDLE_SECONDS;
    }

    private function now(): int
    {
        return $this->clock
            ->now()
            ->getTimestamp();
    }
}
