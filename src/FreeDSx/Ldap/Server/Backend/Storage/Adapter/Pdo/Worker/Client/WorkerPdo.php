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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Client;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Operation;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\QueryException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\Worker;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\WorkerPool;
use PDO;
use PDOException;

/**
 * Runs all statements of a transaction on one query worker, and any other on whichever is free.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class WorkerPdo extends PDO
{
    private ?Worker $transaction = null;

    /**
     * Thrown again for every later statement, like a driver whose connection is lost.
     */
    private ?PDOException $loss = null;

    /**
     * The parent's constructor is not called since it would connect.
     */
    public function __construct(
        private readonly WorkerPool $readers,
        private readonly WorkerPool $writers,
        private readonly PdoErrorFactory $errors,
    ) {}

    public function __destruct()
    {
        if ($this->transaction === null) {
            return;
        }

        // The database rolls an abandoned transaction back once its connection ends.
        $this->transaction->end();
        $this->writers->release($this->transaction);
    }

    /**
     * @param array<array-key, mixed> $options
     */
    public function prepare(
        string $query,
        array $options = [],
    ): WorkerStatement {
        return new WorkerStatement(
            $this,
            $query,
        );
    }

    public function query(
        string $query,
        ?int $fetchMode = null,
        mixed ...$fetchModeArgs,
    ): WorkerStatement {
        $statement = $this->prepare($query);
        $statement->execute();

        return $statement;
    }

    /**
     * Runs a command that may also begin a transaction.
     */
    public function exec(string $statement): int
    {
        return $this->askWriter(
            Operation::Command,
            [$statement],
        )->affected;
    }

    public function beginTransaction(): bool
    {
        if ($this->transaction !== null) {
            throw new PDOException('There is already an active transaction');
        }
        $this->askWriter(Operation::Begin);

        return true;
    }

    public function commit(): bool
    {
        return $this->finish(Operation::Commit);
    }

    public function rollBack(): bool
    {
        return $this->finish(Operation::RollBack);
    }

    public function inTransaction(): bool
    {
        return $this->transaction !== null;
    }

    /**
     * @param array<array-key, mixed> $arguments
     * @throws PDOException
     */
    public function run(
        Operation $operation,
        array $arguments,
    ): WorkerAnswer {
        if ($this->transaction !== null) {
            return $this->askInTransaction(
                $this->transaction,
                $operation,
                $arguments,
            );
        }
        $this->assertNotLost();
        $worker = $this->readers->take();

        try {
            return $this->ask(
                $worker,
                $operation,
                $arguments,
            );
        } finally {
            $this->readers->release($worker);
        }
    }

    /**
     * @throws PDOException
     */
    private function finish(Operation $operation): bool
    {
        if ($this->transaction === null) {
            throw new PDOException('There is no active transaction');
        }
        $this->askInTransaction(
            $this->transaction,
            $operation,
        );

        return true;
    }

    /**
     * @param array<array-key, mixed> $arguments
     * @throws PDOException
     */
    private function askWriter(
        Operation $operation,
        array $arguments = [],
    ): WorkerAnswer {
        if ($this->transaction === null) {
            $this->assertNotLost();
            $this->transaction = $this->writers->take();
        }

        return $this->askInTransaction(
            $this->transaction,
            $operation,
            $arguments,
        );
    }

    /**
     * @param array<array-key, mixed> $arguments
     * @throws PDOException
     */
    private function askInTransaction(
        Worker $worker,
        Operation $operation,
        array $arguments = [],
    ): WorkerAnswer {
        try {
            return $this->ask(
                $worker,
                $operation,
                $arguments,
            );
        } finally {
            // A command may not have begun one, and the database can end it on its own to resolve a deadlock.
            if (!$worker->isInTransaction()) {
                $this->transaction = null;
                $this->writers->release($worker);
            }
        }
    }

    /**
     * @param array<array-key, mixed> $arguments
     * @throws PDOException
     */
    private function ask(
        Worker $worker,
        Operation $operation,
        array $arguments,
    ): WorkerAnswer {
        try {
            return $worker->ask(
                $operation,
                $arguments,
            );
        } catch (QueryException $e) {
            if ($this->errors->of($e)->isConnectionLost()) {
                $this->loss = $e;
                $this->disconnect($worker);
                // A database that restarted has dropped the other connections too.
                $this->readers->disconnectIdle();
                $this->writers->disconnectIdle();
            }

            throw $e;
        }
    }

    private function disconnect(Worker $worker): void
    {
        if ($worker->isInTransaction()) {
            // On a new connection the rest of the transaction would be stored on its own.
            $worker->end();

            return;
        }

        $worker->disconnect();
    }

    /**
     * @throws PDOException
     */
    private function assertNotLost(): void
    {
        if ($this->loss !== null) {
            throw $this->loss;
        }
    }
}
