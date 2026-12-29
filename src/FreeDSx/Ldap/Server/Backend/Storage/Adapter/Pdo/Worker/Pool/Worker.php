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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Client\WorkerAnswer;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Client\WorkerConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Operation;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\QueryException;
use FreeDSx\Ldap\Server\System\Process\Script\ScriptProcess;

/**
 * A process that runs one database statement at a time.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class Worker
{
    public function __construct(
        private readonly ScriptProcess $process,
        private readonly WorkerConnection $connection,
    ) {}

    /**
     * @param array<array-key, mixed> $arguments
     * @throws QueryException when the operation failed or the process is gone.
     */
    public function ask(
        Operation $operation,
        array $arguments = [],
    ): WorkerAnswer {
        return $this->connection->ask(
            $operation,
            $arguments,
        );
    }

    /**
     * Has the next statement run on a new connection to the database.
     */
    public function disconnect(): void
    {
        $this->connection->tell(Operation::Disconnect);
    }

    /**
     * Whether the last operation left it inside of a transaction.
     */
    public function isInTransaction(): bool
    {
        return $this->connection->isInTransaction();
    }

    /**
     * Whether it can take another statement.
     */
    public function isUsable(): bool
    {
        return $this->connection->isReady();
    }

    /**
     * Has the process end once it is done with what it does.
     */
    public function end(): void
    {
        $this->connection->close();
    }

    public function kill(): void
    {
        // Without its connection the process ends by itself, even when it cannot be killed.
        $this->end();
        $this->process->kill();
    }

    /**
     * Whether the process has ended (the system keeps a trace of it until this is asked).
     */
    public function hasEnded(): bool
    {
        return !$this->process->isRunning();
    }

    /**
     * Blocks until the process has ended.
     */
    public function awaitEnd(): void
    {
        $this->process->awaitEnd();
    }
}
