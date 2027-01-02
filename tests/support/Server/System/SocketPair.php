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

namespace Tests\Support\FreeDSx\Ldap\Server\System;

use RuntimeException;

use function stream_socket_pair;

use const STREAM_IPPROTO_IP;
use const STREAM_PF_INET;
use const STREAM_PF_UNIX;
use const STREAM_SOCK_STREAM;

/**
 * Two sockets connected to each other.
 */
final class SocketPair
{
    /**
     * @return array{resource, resource}
     *
     * @throws RuntimeException when the system has no sockets to give
     */
    public static function open(): array
    {
        $pair = stream_socket_pair(
            OperatingSystem::isWindows() ? STREAM_PF_INET : STREAM_PF_UNIX,
            STREAM_SOCK_STREAM,
            STREAM_IPPROTO_IP,
        );
        if ($pair === false) {
            throw new RuntimeException('The sockets could not be opened.');
        }

        return [$pair[0], $pair[1]];
    }
}
