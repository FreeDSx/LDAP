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

namespace FreeDSx\Ldap\Server\ServerRunner\Runtime\Socket;

use FreeDSx\Socket\Io\BlockingIo;
use FreeDSx\Socket\Io\IoInterface;
use FreeDSx\Socket\Io\Waiter\StreamWaiterInterface;
use FreeDSx\Socket\Timeout\SwooleTimerEnforcer;

/**
 * Sockets whose waits yield to the other clients of the process.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SwooleSocketRuntime implements SocketRuntimeInterface
{
    public function io(): IoInterface
    {
        return new BlockingIo(new SwooleTimerEnforcer());
    }

    /**
     * Swoole already turns a connection that blocks into one that yields.
     */
    public function streamWaiter(): ?StreamWaiterInterface
    {
        return null;
    }

    /**
     * Swoole cannot provide the certificate, and asking for one breaks StartTLS.
     */
    public function capturesPeerCertificates(): bool
    {
        return false;
    }

    public function backlog(): ?int
    {
        return null;
    }

    public function watchableStreams(): ?int
    {
        return null;
    }
}
