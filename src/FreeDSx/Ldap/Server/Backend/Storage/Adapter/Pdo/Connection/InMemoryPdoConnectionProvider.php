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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoTransactionDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use PDO;
use PDOException;

/**
 * Serves the only connection an in-memory database exists in, and never replaces it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class InMemoryPdoConnectionProvider implements PdoConnectionProviderInterface
{
    private PdoTxState $txState;

    public function __construct(
        private readonly PDO $pdo,
        private readonly PdoTransactionDialectInterface $dialect,
    ) {
        $this->txState = new PdoTxState();
    }

    /**
     * @throws StorageIoException while a transaction a failure left open cannot be confirmed closed
     */
    public function get(): PDO
    {
        if ($this->txState->isReplaceable()) {
            $this->recover();
        }

        $this->txState->assertUsable();

        return $this->pdo;
    }

    public function txState(): PdoTxState
    {
        return $this->txState;
    }

    /**
     * The connection is never closed.
     */
    public function onConnectionClosed(Closure $listener): void {}

    /**
     * Keeps the connection: dropping it would drop the database.
     */
    public function reset(): void {}

    public function discard(): void
    {
        $this->txState->lost = true;
    }

    /**
     * Read on the only connection, as another one would find an empty database.
     */
    public function apart(Closure $read): mixed
    {
        return $read();
    }

    /**
     * Every caller already uses this connection.
     */
    public function release(): void {}

    /**
     * @throws StorageIoException when a transaction is still open after rolling it back
     */
    private function recover(): void
    {
        $rollBackFailure = null;
        try {
            $this->dialect->rollBack($this->pdo);
        } catch (PDOException $e) {
            $rollBackFailure = $e;
        }

        if (!$this->dialect->isOutsideTransaction($this->pdo)) {
            throw new StorageIoException(
                'The in-memory database is inside a transaction that could not be rolled back.',
                $rollBackFailure,
            );
        }

        $this->txState = new PdoTxState();
    }
}
