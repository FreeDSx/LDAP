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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\FiberPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnectionPool;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnectionProviderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SharedPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\ImmediateWriterQueue;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriterQueueInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriteScope;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Initialization\ConfigurationChecks;
use FreeDSx\Ldap\Server\Initialization\Requirement\SeveralConnectionsStorageRequirement;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use FreeDSx\Ldap\ServerOptions;
use PDO;

/**
 * Storage reached from a task for each client (a query blocks all of them unless it pauses).
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class FiberStorageRuntime implements StorageRuntimeInterface
{
    public function __construct(
        private readonly EventLoopTaskSpawner $tasks,
        private readonly ClockInterface $clock,
    ) {}

    public function readConnections(
        PDO $initial,
        Closure $open,
    ): PdoConnectionProviderInterface {
        return new FiberPdoConnectionProvider(
            new SharedPdoConnectionProvider(
                $initial,
                $open,
            ),
            new PdoConnectionPool(
                $open,
                $this->clock,
            ),
            $this->tasks,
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
        return new ConfigurationChecks([new SeveralConnectionsStorageRequirement($options)]);
    }
}
