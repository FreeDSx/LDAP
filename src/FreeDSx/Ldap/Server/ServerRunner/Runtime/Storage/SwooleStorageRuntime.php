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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\CoroutinePdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnectionProviderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\ImmediateWriterQueue;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\SwooleWriterQueue;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriterQueueInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriteScope;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Initialization\Advisory\BlockingSqliteAdvisory;
use FreeDSx\Ldap\Server\Initialization\ConfigurationChecks;
use FreeDSx\Ldap\Server\Initialization\Requirement\ConnectionPerClientStorageRequirement;
use FreeDSx\Ldap\ServerOptions;
use PDO;

/**
 * Storage reached from many coroutines of one process at a time.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SwooleStorageRuntime implements StorageRuntimeInterface
{
    public function readConnections(
        PDO $initial,
        Closure $open,
    ): PdoConnectionProviderInterface {
        return new CoroutinePdoConnectionProvider($open);
    }

    public function transactions(
        PdoConfig $config,
        PdoTransactionDialectInterface $dialect,
    ): PdoTransactionDialectInterface {
        return $dialect;
    }

    public function writerQueue(
        PdoConfig $config,
        WriteScope $scope,
        Closure $inOneTransaction,
    ): WriterQueueInterface {
        if (!$config->getSerializeSwooleWrites()) {
            return new ImmediateWriterQueue();
        }

        // Batched only where nothing else can commit under the batch's snapshot and leave a job reading stale rows.
        return new SwooleWriterQueue(
            batchWrapper: $config->getDriver()->serializesWrites()
                ? $inOneTransaction
                : null,
            scope: $scope,
        );
    }

    public function checks(ServerOptions $options): ConfigurationChecks
    {
        return new ConfigurationChecks(
            [new ConnectionPerClientStorageRequirement($options)],
            [new BlockingSqliteAdvisory($options)],
        );
    }
}
