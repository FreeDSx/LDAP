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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Pause;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoTxState;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\YieldingSleeperInterface;
use PDO;
use Pdo\Sqlite;
use WeakMap;

use function hrtime;

/**
 * Pauses a statement from a function that SQLite calls on each row.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SqliteStatementPause implements StatementPauseInterface
{
    private const FUNCTION = 'freedsx_pause';

    /**
     * A paused statement keeps what it sorted so far in memory.
     */
    private const MAX_PAUSED = 16;

    /**
     * @var WeakMap<PDO, true>
     */
    private WeakMap $connections;

    private int $sliceStart = 0;

    private int $paused = 0;

    /**
     * @param int $slice How long a statement may run between two pauses, in nanoseconds.
     */
    public function __construct(
        private readonly YieldingSleeperInterface $sleeper,
        private readonly int $slice = 5_000_000,
    ) {
        $this->connections = new WeakMap();
    }

    public function starting(
        PDO $pdo,
        PdoTxState $transaction,
    ): void {
        if (!isset($this->connections[$pdo])) {
            $this->register(
                $pdo,
                $transaction,
            );
            $this->connections[$pdo] = true;
        }

        $this->sliceStart = hrtime(true);
    }

    public function before(string $conditions): string
    {
        $pause = self::FUNCTION . '()';

        return $conditions === ''
            ? $pause
            : "$pause AND $conditions";
    }

    private function register(
        PDO $pdo,
        PdoTxState $transaction,
    ): void {
        $onRow = fn(): int => $this->onRow($transaction);

        if ($pdo instanceof Sqlite) {
            $pdo->createFunction(
                self::FUNCTION,
                $onRow,
                0,
            );

            return;
        }

        $pdo->sqliteCreateFunction(
            self::FUNCTION,
            $onRow,
            0,
        );
    }

    /**
     * Always true for the row to go on to the other conditions.
     */
    private function onRow(PdoTxState $transaction): int
    {
        if (hrtime(true) - $this->sliceStart >= $this->slice && $this->mayPause($transaction)) {
            $this->pause();
        }

        return 1;
    }

    private function mayPause(PdoTxState $transaction): bool
    {
        // A pause in a transaction would keep the write lock from everyone else.
        return $transaction->depth === 0
            && $this->paused < self::MAX_PAUSED;
    }

    private function pause(): void
    {
        $this->paused++;

        try {
            $this->sleeper->yield();
        } finally {
            $this->paused--;
        }

        $this->sliceStart = hrtime(true);
    }
}
