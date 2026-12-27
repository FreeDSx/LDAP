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

namespace Tests\Support\FreeDSx\Ldap\Server;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Socket\SocketRuntimeInterface;
use FreeDSx\Ldap\Server\SocketServerFactory;
use FreeDSx\Socket\SocketServer;
use FreeDSx\Socket\SocketServerOptions;

use function file_exists;
use function getmypid;
use function posix_kill;

use const SIGKILL;

/**
 * Ends the process at once on any bind while a file exists, as a worker the runtime ends before it can start would.
 */
final readonly class FailingBindSocketServerFactory extends SocketServerFactory
{
    public function __construct(
        NetworkConfig $network,
        SocketRuntimeInterface $runtime,
        EventLogger $eventLogger,
        bool $reusePort,
        private string $faultFile,
    ) {
        parent::__construct(
            $network,
            $runtime,
            $eventLogger,
            $reusePort,
        );
    }

    protected function bind(
        string $resource,
        ?int $port,
        SocketServerOptions $options,
    ): SocketServer {
        if (file_exists($this->faultFile)) {
            posix_kill(
                (int) getmypid(),
                SIGKILL,
            );

            throw new RuntimeException('The process outlived its own kill signal.');
        }

        return parent::bind(
            $resource,
            $port,
            $options,
        );
    }
}
