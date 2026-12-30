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
use FreeDSx\Socket\Timeout\BlockingSelectEnforcer;

/**
 * Sockets that may block the process of the one client they serve.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PcntlSocketRuntime implements SocketRuntimeInterface
{
    public function io(): IoInterface
    {
        return new BlockingIo(new BlockingSelectEnforcer());
    }

    public function streamWaiter(): ?StreamWaiterInterface
    {
        return null;
    }

    public function capturesPeerCertificates(): bool
    {
        return true;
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
