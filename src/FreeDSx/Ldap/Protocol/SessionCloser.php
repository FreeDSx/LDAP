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

namespace FreeDSx\Ldap\Protocol;

use FreeDSx\Asn1\Exception\EncoderException;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Server\Metrics\Observation\ConnectionObservation;
use FreeDSx\Socket\Exception\ConnectionException as SocketException;
use Throwable;

/**
 * Ends a client session with the notice the session-end policy chooses for why it ended.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SessionCloser
{
    public function __construct(
        private ServerQueue $queue,
        private SessionEndPolicy $sessionEndPolicy,
    ) {}

    /**
     * Ends the session because the server process is shutting down.
     *
     * @throws EncoderException
     */
    public function shuttingDown(): void
    {
        try {
            $this->sessionEndPolicy->shuttingDown();
        } finally {
            $this->queue->close();
        }
    }

    /**
     * Ends the session because the server can no longer serve it.
     *
     * @throws EncoderException
     */
    public function unavailable(): void
    {
        try {
            $this->sessionEndPolicy->unavailable();
        } finally {
            $this->queue->close();
        }
    }

    /**
     * Ends the session for a failure or for the socket failing while it ends.
     *
     * @throws EncoderException
     */
    public function failed(Throwable $failure): ?ConnectionObservation
    {
        try {
            return $this->sessionEndPolicy->end($failure);
        } catch (SocketException $e) {
            # Ending a session for a socket failure writes nothing to the socket.
            return $this->sessionEndPolicy->end($e);
        }
    }
}
