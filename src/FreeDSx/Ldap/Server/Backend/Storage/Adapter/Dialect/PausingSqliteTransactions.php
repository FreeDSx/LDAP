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

use DateTimeImmutable;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoTransactionDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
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
    /**
     * @param int $busyTimeout How long to wait for the lock, in milliseconds.
     */
    public function __construct(
        private PdoTransactionDialectInterface $transactions,
        private PdoErrorFactory $errors,
        private SleeperInterface $sleeper,
        private ClockInterface $clock,
        private int $busyTimeout,
        private ExponentialBackoff $backoff = new ExponentialBackoff(
            base: 0.001,
            max: 0.01,
        ),
    ) {}

    public function beginTransaction(PDO $pdo): void
    {
        $giveUpAt = $this->clock->now()->modify("+{$this->busyTimeout} milliseconds");
        $attempt = 0;

        while (!$this->tryToBegin($pdo, $giveUpAt)) {
            $this->sleeper->sleep($this->backoff->delayFor(++$attempt));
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

    /**
     * @throws PDOException when it failed for another reason than the lock, or it is time to give up
     */
    private function tryToBegin(
        PDO $pdo,
        DateTimeImmutable $giveUpAt,
    ): bool {
        $resetTimeout = "PRAGMA busy_timeout = {$this->busyTimeout}";

        try {
            // Sent as one command to leave no gap once the lock is held.
            $pdo->exec("PRAGMA busy_timeout = 0; BEGIN IMMEDIATE; {$resetTimeout}");

            return true;
        } catch (PDOException $e) {
            if (!$this->errors->of($e)->isRetryableConflict()) {
                throw $e;
            }
            if ($this->clock->now() < $giveUpAt) {
                return false;
            }
            $pdo->exec($resetTimeout);

            throw $e;
        }
    }
}
