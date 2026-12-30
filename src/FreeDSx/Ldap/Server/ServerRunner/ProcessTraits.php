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

namespace FreeDSx\Ldap\Server\ServerRunner;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\WorkerLimits;
use FreeDSx\Ldap\Server\Config\Storage\StorageConfigInterface;

/**
 * What the type of a server means for the processes that serve its clients.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ProcessTraits
{
    /**
     * @param bool $supportsMultipleWorkers Whether the process holds nothing that several workers would need to share.
     * @param int $descriptorsPerClient The files and sockets each client keeps open, its own connection included.
     * @param int $socketsPerClient How many of them are sockets that the process waits on.
     */
    public function __construct(
        public bool $supportsMultipleWorkers,
        public int $descriptorsPerClient,
        public int $socketsPerClient = 1,
    ) {}

    public static function ofDirectory(
        StorageConfigInterface $storage,
        WorkerLimits $queryWorkers,
    ): self {
        return new self(
            $storage->isMultiProcessSafe(),
            // A query worker holds the connection to the database instead of this process.
            $queryWorkers->takeEveryRead()
                ? 1
                : 1 + $storage->descriptorsPerConnection(),
        );
    }
}
