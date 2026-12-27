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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\System\Clock\ExponentialBackoff;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use PDO;
use PDOException;

/**
 * SQLite transactions that wait for the write lock without blocking the other clients of the process.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PausingSqliteTransactions implements PdoTransactionDialectInterface
{
    private const MILLISECONDS_PER_SECOND = 1_000;

    /**
     * @param int $busyTimeout How long to wait for the lock, in milliseconds.
     */
    public function __construct(
        private PdoTransactionDialectInterface $transactions,
        private PdoErrorFactory $errors,
        private SleeperInterface $sleeper,
        private int $busyTimeout,
        private ExponentialBackoff $backoff = new ExponentialBackoff(
            base: 0.001,
            max: 0.05,
        ),
    ) {}

    public function beginTransaction(PDO $pdo): void
    {
        $waited = 0.0;
        $attempt = 0;

        while (true) {
            try {
                $this->beginWithoutWaiting($pdo);

                return;
            } catch (PDOException $e) {
                if (!$this->mayWaitLonger($e, $waited)) {
                    throw $e;
                }
            }

            $delay = $this->backoff->delayFor(++$attempt);
            $this->sleeper->sleep($delay);
            $waited += $delay;
        }
    }

    public function commit(PDO $pdo): void
    {
        $this->transactions->commit($pdo);
    }

    public function rollBack(PDO $pdo): void
    {
        $this->transactions->rollBack($pdo);
    }

    public function isOutsideTransaction(PDO $pdo): bool
    {
        return $this->transactions->isOutsideTransaction($pdo);
    }

    private function beginWithoutWaiting(PDO $pdo): void
    {
        $pdo->exec('PRAGMA busy_timeout = 0');

        try {
            $this->transactions->beginTransaction($pdo);
        } finally {
            $pdo->exec('PRAGMA busy_timeout = ' . $this->busyTimeout);
        }
    }

    private function mayWaitLonger(
        PDOException $failure,
        float $waited,
    ): bool {
        return $waited < $this->busyTimeout / self::MILLISECONDS_PER_SECOND
            && $this->errors->of($failure)->isRetryableConflict();
    }
}
