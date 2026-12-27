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

namespace FreeDSx\Ldap\Server\ServerRunner\Runtime\Storage;

use Closure;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoTransactionDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\PausingSqliteTransactions;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\FiberPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnectionProviderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\ImmediateWriterQueue;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriterQueueInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriteScope;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\Initialization\ConfigurationChecks;
use FreeDSx\Ldap\Server\Initialization\Requirement\ConnectionPerClientStorageRequirement;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use FreeDSx\Ldap\ServerOptions;
use PDO;

/**
 * Storage reached from a task for each client (a query blocks all of them until it is done).
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class FiberStorageRuntime implements StorageRuntimeInterface
{
    public function __construct(
        private readonly EventLoopTaskSpawner $tasks,
        private readonly SleeperInterface $sleeper,
    ) {}

    public function readConnections(
        PDO $initial,
        Closure $open,
    ): PdoConnectionProviderInterface {
        return new FiberPdoConnectionProvider(
            $initial,
            $open,
            $this->tasks,
        );
    }

    public function transactions(
        PdoConfig $config,
        PdoTransactionDialectInterface $dialect,
    ): PdoTransactionDialectInterface {
        if ($config->getDriver() !== PdoDriver::Sqlite) {
            return $dialect;
        }

        return new PausingSqliteTransactions(
            $dialect,
            new PdoErrorFactory($config->getDriver()),
            $this->sleeper,
            $config->getSqliteBusyTimeout(),
        );
    }

    /**
     * There is nothing to queue since no other task runs inside a write transaction.
     */
    public function writerQueue(
        PdoConfig $config,
        WriteScope $scope,
        Closure $inOneTransaction,
    ): WriterQueueInterface {
        return new ImmediateWriterQueue();
    }

    public function checks(ServerOptions $options): ConfigurationChecks
    {
        return new ConfigurationChecks([new ConnectionPerClientStorageRequirement($options)]);
    }
}
