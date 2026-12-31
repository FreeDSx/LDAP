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
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\Request\SaslBindRequest;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\Session\SessionEnd;
use FreeDSx\Ldap\Protocol\Session\SessionEnding;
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
    /**
     * How long a client that was told why its session failed has to close the connection itself.
     */
    private const DISCARD_SECONDS = 2.0;

    public function __construct(
        private ServerQueue $queue,
        private SessionEndPolicy $sessionEndPolicy,
        private SessionEnding $ending,
    ) {}

    /**
     * Ends the session because the server process is shutting down, once the request being processed is answered.
     *
     * @throws EncoderException
     */
    public function shuttingDown(): void
    {
        $this->end(SessionEnd::ShuttingDown);
    }

    /**
     * Ends the session because the server can no longer serve it, once the request being processed is answered.
     *
     * @throws EncoderException
     */
    public function unavailable(): void
    {
        $this->end(SessionEnd::Unavailable);
    }

    /**
     * Holds back an end that arrives while the request is processed, since it may write before it is answered.
     */
    public function holdFor(LdapMessageRequest $message): void
    {
        if ($this->mayWaitOnTheClient($message)) {
            $this->ending->beginWaitingOnTheClient();

            return;
        }

        $this->ending->begin();
    }

    /**
     * Whether the request being processed may wait on the client without end.
     */
    public function isWaitingOnTheClient(): bool
    {
        return $this->ending->isWaitingOnTheClient();
    }

    /**
     * Sends the end held while the request was processed, now that it has been answered.
     *
     * @throws EncoderException
     */
    public function releaseHeld(): void
    {
        $end = $this->ending->finish();

        # A request that closed the session itself, such as an unbind, leaves nobody to notify.
        if ($end !== null && $this->queue->isConnected()) {
            $this->send($end);
        }
    }

    /**
     * Ends the session for a failure or for the socket failing while it ends.
     *
     * @throws EncoderException
     */
    public function failed(Throwable $failure): ?ConnectionObservation
    {
        # The failure's own notice replaces any end that arrives before it is written.
        $this->ending->begin();

        try {
            return $this->sessionEndPolicy->end($failure);
        } catch (SocketException $e) {
            # Ending a session for a socket failure writes nothing to the socket.
            return $this->sessionEndPolicy->end($e);
        } finally {
            $heldEnd = $this->ending->finish();

            if ($heldEnd === null && !$failure instanceof SocketException) {
                $this->ending->notified();
            }
        }
    }

    /**
     * Closes the connection, giving a client that was told why its session failed time to close it first.
     */
    public function close(): void
    {
        if (!$this->queue->isConnected()) {
            return;
        }

        if ($this->ending->isNotified() && !$this->queue->hasFailedWrite()) {
            # A close with input still unread can cost the client the notice it was sent.
            $this->queue->discardInput(self::DISCARD_SECONDS);
        }
        $this->queue->close();
    }

    /**
     * @throws EncoderException
     */
    private function end(SessionEnd $end): void
    {
        if ($this->ending->hold($end)) {
            return;
        }

        if ($this->ending->isNotified()) {
            $this->queue->close();

            return;
        }

        $this->send($end);
    }

    /**
     * @throws EncoderException
     */
    private function send(SessionEnd $end): void
    {
        try {
            match ($end) {
                SessionEnd::ShuttingDown => $this->sessionEndPolicy->shuttingDown(),
                SessionEnd::Unavailable => $this->sessionEndPolicy->unavailable(),
            };
        } finally {
            $this->queue->close();
        }
    }

    /**
     * A search or a SASL bind is ended at once, since either may wait on the client without end.
     */
    private function mayWaitOnTheClient(LdapMessageRequest $message): bool
    {
        $request = $message->getRequest();

        return $request instanceof SaslBindRequest
            || OperationType::classify($request) === OperationType::Search;
    }
}
