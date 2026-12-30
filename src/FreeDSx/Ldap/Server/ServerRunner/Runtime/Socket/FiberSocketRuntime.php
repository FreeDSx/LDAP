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

use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Socket\Io\EventLoopIo;
use FreeDSx\Socket\Io\IoInterface;
use FreeDSx\Socket\Io\Waiter\EventLoopWaiter;
use FreeDSx\Socket\Io\Waiter\StreamWaiterInterface;

/**
 * Sockets that let the other clients of the process run while they wait on the event loop.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class FiberSocketRuntime implements SocketRuntimeInterface
{
    /**
     * Many clients can arrive while the one process that accepts them is busy.
     */
    private const BACKLOG = 1024;

    public function __construct(private readonly EventLoop $loop) {}

    public function io(): IoInterface
    {
        return new EventLoopIo($this->streamWaiter());
    }

    public function streamWaiter(): StreamWaiterInterface
    {
        return new EventLoopWaiter($this->loop);
    }

    public function capturesPeerCertificates(): bool
    {
        return true;
    }

    public function backlog(): ?int
    {
        return self::BACKLOG;
    }

    public function watchableStreams(): ?int
    {
        return $this->loop->maxStreams();
    }
}
