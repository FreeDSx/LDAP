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

use FreeDSx\Socket\Io\IoInterface;
use FreeDSx\Socket\Io\Waiter\StreamWaiterInterface;

/**
 * How the sockets of a server work under its runner.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface SocketRuntimeInterface
{
    /**
     * How the listener and its clients wait.
     */
    public function io(): IoInterface;

    /**
     * How a connection to another server waits, or null for one that blocks.
     */
    public function streamWaiter(): ?StreamWaiterInterface;

    /**
     * Whether a client's certificate can be read once TLS is negotiated.
     */
    public function capturesPeerCertificates(): bool;

    /**
     * How many clients can wait to be accepted, or null for PHP's default.
     */
    public function backlog(): ?int;

    /**
     * The most descriptors one process can wait on at once, or null without a limit.
     */
    public function watchableStreams(): ?int;
}
