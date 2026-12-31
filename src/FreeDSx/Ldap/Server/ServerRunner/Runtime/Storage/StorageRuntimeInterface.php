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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\StorageConnections;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriterQueueInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriteScope;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;
use FreeDSx\Ldap\ServerOptions;
use PDO;

/**
 * How the clients of a runner share the directory's storage.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface StorageRuntimeInterface
{
    /**
     * How the clients reach a database that more than one connection can open.
     *
     * @param PDO $initial The connection opened to prepare the database.
     * @param Closure(): PDO $open
     */
    public function connections(
        PdoConfig $config,
        PDO $initial,
        Closure $open,
    ): StorageConnections;

    /**
     * @param Closure(Closure(): void): void $inOneTransaction Runs a batch of writes as one transaction.
     */
    public function writerQueue(
        PdoConfig $config,
        WriteScope $scope,
        Closure $inOneTransaction,
    ): WriterQueueInterface;

    /**
     * What the runner needs of the storage.
     *
     * @return list<RequirementInterface>
     */
    public function requirements(ServerOptions $options): array;
}
