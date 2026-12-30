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
use FreeDSx\Ldap\Server\Backend\ResettableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\SqlQuery;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Statement\PdoStatementPool;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Statement\PooledStatement;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\CommittedReads\CommittedReadsInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ConnectionLease\ConnectionLeaseInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\TransactionListener\TransactionListenerInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\TransactionListener\TransactionListenersInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageBusyException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageResourceExhaustedException;
use PDO;

/**
 * One connection provider together with the statement pool and transactor drawn from it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PdoConnection implements
    TransactionalWriteInterface,
    TransactionListenersInterface,
    CommittedReadsInterface,
    ConnectionLeaseInterface,
    ResettableInterface
{
    /**
     * @param PdoStatementPool $statements Must draw from $provider.
     * @param PdoTransactor $transactor Must draw from $provider.
     * @param ?LongReads $longReads Null when they run like any other read.
     */
    public function __construct(
        private PdoConnectionProviderInterface $provider,
        private PdoStatementPool $statements,
        private PdoTransactor $transactor,
        private ?LongReads $longReads = null,
    ) {}

    /**
     * @param list<string|int|null> $params
     *
     * @throws StorageIoException when the statement cannot be prepared, or the connection to the database is lost
     * @throws StorageResourceExhaustedException when the database exhausts its available resources
     */
    public function execute(
        string $query,
        array $params = [],
    ): PooledStatement {
        return $this->statements->execute(
            $query,
            $params,
        );
    }

    /**
     * Reads what the query selects, on another connection when it can take long.
     *
     * @throws StorageIoException when the statement cannot be prepared, or the connection to the database is lost
     * @throws StorageResourceExhaustedException when the database exhausts its available resources
     */
    public function query(SqlQuery $query): PooledStatement
    {
        return $this->statementsFor($query)->execute(
            $query->sql,
            $query->params,
        );
    }

    /**
     * Whether the query runs on another connection, with every row it selects held in memory at once.
     */
    public function runsApart(SqlQuery $query): bool
    {
        return $this->statementsFor($query) !== $this->statements;
    }

    /**
     * Whether a query that can take long may run on another connection at the moment.
     */
    public function canReadApart(): bool
    {
        // Only the connection of an open transaction sees what it has changed.
        return $this->longReads !== null && $this->provider->txState()->depth === 0;
    }

    /**
     * @template TResult
     *
     * @param callable(): TResult $operation
     *
     * @return TResult
     *
     * @throws StorageBusyException when a conflict outlasts the retry budget, or another transaction keeps a lock too long
     * @throws StorageIoException when the connection to the database is lost
     * @throws StorageResourceExhaustedException when the database exhausts its available resources
     */
    public function atomic(callable $operation): mixed
    {
        return $this->transactor->atomic($operation);
    }

    /**
     * Runs within the caller's open transaction, starting one only when none is active.
     *
     * @template TResult
     *
     * @param callable(): TResult $operation
     *
     * @return TResult
     * @throws StorageResourceExhaustedException when the database exhausts its available resources
     */
    public function joinAtomic(callable $operation): mixed
    {
        return $this->transactor->joinAtomic($operation);
    }

    public function listen(
        object $key,
        TransactionListenerInterface $listener,
    ): bool {
        return $this->transactor->listen(
            $key,
            $listener,
        );
    }

    /**
     * Hands the operation the current connection, translating its failures as it would a pooled statement's.
     *
     * @template TResult
     * @param callable(PDO): TResult $operation
     * @return TResult
     * @throws StorageBusyException when another transaction keeps a lock too long
     * @throws StorageIoException when the connection to the database is lost
     * @throws StorageResourceExhaustedException when the database exhausts its available resources
     */
    public function usingPdo(callable $operation): mixed
    {
        return $this->statements->usingPdo($operation);
    }

    public function committed(Closure $read): mixed
    {
        return $this->provider->apart($read);
    }

    public function release(): void
    {
        $this->provider->release();
    }

    /**
     * Drops the connection and every statement prepared on it, for when the process no longer owns them.
     */
    public function reset(): void
    {
        $this->provider->reset();
        $this->statements->reset();
        $this->longReads?->reset();
    }

    private function statementsFor(SqlQuery $query): PdoStatementPool
    {
        if (!$query->isLong || !$this->canReadApart()) {
            return $this->statements;
        }

        return $this->longReads?->statements() ?? $this->statements;
    }
}
