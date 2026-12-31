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
use FreeDSx\Ldap\Exception\MessageDecodeException;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\Session\SessionResumerInterface;
use FreeDSx\Ldap\Protocol\Session\SessionTeardownInterface;
use FreeDSx\Ldap\Protocol\Session\SwitchableDispatcher;
use FreeDSx\Ldap\Server\Metrics\Observation\ConnectionObservation;
use Throwable;

/**
 * Handles server-client specific protocol interactions.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ServerProtocolHandler
{
    public function __construct(
        private ServerQueue $queue,
        private SwitchableDispatcher $dispatcher,
        private SessionCloser $closer,
        private DecodeFailureResponder $decodeFailures,
        private SessionTeardownInterface $teardown,
    ) {}

    /**
     * Listens for messages from the socket and handles the responses/actions needed.
     *
     * @return ?ConnectionObservation The connection-timeout that ended the session, or null for a normal close.
     *
     * @throws EncoderException
     */
    public function handle(): ?ConnectionObservation
    {
        try {
            $this->readMessages();

            return null;
        } catch (Throwable $e) {
            $observation = $this->closer->failed($e);
            # The trace of a failure can hold the request it came from.
            unset($e);

            return $observation;
        } finally {
            $this->close();
        }
    }

    /**
     * Used asynchronously to end a client session when the server process is shutting down.
     *
     * @throws EncoderException
     */
    public function shutdown(): void
    {
        $this->closer->shuttingDown();
    }

    /**
     * Used asynchronously to end a client session the server can no longer serve.
     *
     * @throws EncoderException
     */
    public function endAsUnavailable(): void
    {
        $this->closer->unavailable();
    }

    /**
     * Used asynchronously to have the session keep its connection and switch configuration before its next request.
     *
     * @return bool False while a request that may wait on the client is processed.
     */
    public function switchTo(SessionResumerInterface $resumer): bool
    {
        if ($this->closer->isWaitingOnTheClient()) {
            return false;
        }
        $this->dispatcher->switchTo($resumer);

        return true;
    }

    /**
     * Used asynchronously to end what a request still waits for once the server no longer waits for the session.
     */
    public function abort(): void
    {
        $this->teardown->abort();
    }

    /**
     * Reads and dispatches messages until the connection is closed or a failure ends the session.
     *
     * @throws EncoderException
     */
    private function readMessages(): void
    {
        while (true) {
            $message = $this->nextMessage();
            if ($message === null) {
                continue;
            }

            $this->process($message);
            # A finished request is released before the wait for the next one.
            unset($message);
            # If a protocol handler closed the TCP connection, then just break here...
            if (!$this->queue->isConnected()) {
                return;
            }
        }
    }

    /**
     * Answers a request before an end of the session that arrives while it is processed.
     *
     * @throws EncoderException
     */
    private function process(LdapMessageRequest $message): void
    {
        $this->closer->holdFor($message);
        # An end that arrived after the read but before the hold has already closed the session.
        if ($this->queue->isConnected()) {
            $this->dispatcher->dispatch($message);
        }
        $this->closer->releaseHeld();
    }

    /**
     * Reads the next request, or null when one that failed to decode was answered instead.
     *
     * @throws MessageDecodeException when the failure cannot be answered.
     */
    private function nextMessage(): ?LdapMessageRequest
    {
        try {
            return $this->queue->getMessage();
        } catch (MessageDecodeException $e) {
            # A message whose envelope parsed is answered by its ID, and the stream is already past it.
            if ($this->decodeFailures->answer($e) !== DecodeFailureOutcome::Unanswerable) {
                return null;
            }

            throw $e;
        }
    }

    private function close(): void
    {
        try {
            $this->closer->close();
        } finally {
            $this->teardown->tearDown();
        }
    }
}
