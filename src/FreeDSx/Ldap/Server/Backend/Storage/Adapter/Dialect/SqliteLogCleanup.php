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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoTransactionDialectInterface;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use PDO;
use PDOException;

use function abs;
use function clearstatcache;
use function filesize;
use function is_file;
use function str_replace;

/**
 * SQLite transactions that move a large write-ahead log into the database once they are committed.
 *
 * Holding the write lock meanwhile avoids the WAL-reset bug of SQLite before 3.51.3.
 *
 * @see https://sqlite.org/wal.html#the_wal_reset_bug
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SqliteLogCleanup implements PdoTransactionDialectInterface
{
    /**
     * The size of the log that calls for a cleanup, in bytes (64 MiB).
     */
    private const MAX_LOG_SIZE = 67_108_864;

    /**
     * How long to leave the log alone after a try, in seconds.
     */
    private const PAUSE = 0.25;

    private const HANDLE = 'log_cleanup';

    private string $databaseFile = '';

    private float $lastTryAt = 0.0;

    /**
     * @param int $busyTimeout How long a statement waits for a lock otherwise, in milliseconds.
     */
    public function __construct(
        private readonly PdoTransactionDialectInterface $transactions,
        private readonly ClockInterface $clock,
        private readonly int $busyTimeout,
        private readonly int $maxLogSize = self::MAX_LOG_SIZE,
    ) {}

    public function beginTransaction(PDO $pdo): void
    {
        $this->transactions->beginTransaction($pdo);
    }

    public function commit(PDO $pdo): void
    {
        $this->findDatabaseFile($pdo);
        $this->transactions->commit($pdo);

        $now = (float) $this->clock->now()->format('U.u');
        if (abs($now - $this->lastTryAt) < self::PAUSE || !$this->isLogTooLarge()) {
            return;
        }
        $this->lastTryAt = $now;

        try {
            $this->cleanUp($pdo);
        } catch (PDOException) {
            // The write is already committed and a later one can clean up.
            $this->undo($pdo);
        }
    }

    public function rollBack(PDO $pdo): void
    {
        $this->transactions->rollBack($pdo);
    }

    public function isOutsideTransaction(PDO $pdo): bool
    {
        return $this->transactions->isOutsideTransaction($pdo);
    }

    private function findDatabaseFile(PDO $pdo): void
    {
        if ($this->databaseFile !== '') {
            return;
        }

        try {
            // Outside of the transaction this could wait behind the searches of other clients.
            $file = $pdo->query("SELECT file FROM pragma_database_list WHERE name = 'main'");
            $this->databaseFile = $file === false
                ? ''
                : (string) $file->fetchColumn();
        } catch (PDOException) {
            // The next commit asks again.
        }
    }

    private function isLogTooLarge(): bool
    {
        $log = $this->databaseFile . '-wal';
        clearstatcache(
            true,
            $log,
        );

        return is_file($log) && filesize($log) >= $this->maxLogSize;
    }

    private function cleanUp(PDO $pdo): void
    {
        $file = str_replace(
            "'",
            "''",
            $this->databaseFile,
        );
        $handle = self::HANDLE;

        // A second handle can clean up while this connection keeps every other writer away.
        $pdo->exec(
            'PRAGMA busy_timeout = 0;'
            . 'BEGIN IMMEDIATE;'
            . "ATTACH '{$file}' AS {$handle};"
            . "PRAGMA {$handle}.wal_checkpoint(PASSIVE);"
            . "DETACH {$handle};"
            . 'ROLLBACK;'
            . $this->resetBusyTimeout(),
        );
    }

    private function undo(PDO $pdo): void
    {
        $steps = [
            'ROLLBACK',
            'DETACH ' . self::HANDLE,
            $this->resetBusyTimeout(),
        ];

        foreach ($steps as $step) {
            try {
                $pdo->exec($step);
            } catch (PDOException) {
                // Nothing to undo, or no connection left.
            }
        }
    }

    private function resetBusyTimeout(): string
    {
        return "PRAGMA busy_timeout = {$this->busyTimeout}";
    }
}
