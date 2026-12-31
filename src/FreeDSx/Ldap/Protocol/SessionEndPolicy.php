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
use FreeDSx\Ldap\Exception\ConnectionException as LdapConnectionException;
use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\Exception\RequestSizeExceededException;
use FreeDSx\Ldap\Exception\RequestValidationException;
use FreeDSx\Ldap\Exception\SessionEndedException;
use FreeDSx\Ldap\Exception\SessionNotResumedException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Logging\ClientTimedOutReason;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Metrics\Observation\ConnectionObservation;
use FreeDSx\Socket\Exception\ConnectionException;
use FreeDSx\Socket\Exception\IdleTimeoutException;
use FreeDSx\Socket\Exception\ReadTimeoutException;
use FreeDSx\Socket\Exception\WriteTimeoutException;
use Throwable;

/**
 * Decides how a failure that ended the read loop closes the client session.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SessionEndPolicy
{
    private const UNAVAILABLE = 'The server is unavailable.';

    public function __construct(
        private DisconnectSender $disconnectSender,
        private EventLogger $eventLogger,
    ) {}

    /**
     * What to report about the close, or null when it is not worth counting.
     *
     * Note: The order is important here.
     *
     * @throws EncoderException
     * @throws ConnectionException when the notice ending the session fails on the socket.
     */
    public function end(Throwable $exception): ?ConnectionObservation
    {
        return match (true) {
            // RFC 4511 §4.1.1: a message ID that is zero or reused cannot frame a solicited response.
            $exception instanceof RequestValidationException => $this->disconnect($exception->getMessage()),
            // The client stopped reading mid-response, so nothing further can be sent.
            $exception instanceof WriteTimeoutException => $this->timedOut(
                ClientTimedOutReason::Write,
                $exception,
                ConnectionObservation::WriteTimeout,
            ),
            // The client sent nothing within the read timeout, and there is nothing to send back.
            $exception instanceof IdleTimeoutException => $this->timedOut(
                ClientTimedOutReason::Idle,
                $exception,
                ConnectionObservation::IdleTimeout,
            ),
            // A request began to arrive but did not finish in time, and there is no request to answer.
            $exception instanceof ReadTimeoutException => $this->timedOut(
                ClientTimedOutReason::Read,
                $exception,
                ConnectionObservation::ReadTimeout,
            ),
            // An ordinary client disconnect, which the runner's lifecycle logging already records.
            $exception instanceof ConnectionException => null,
            // RFC 4511 §4.1.1, carrying the cause so the log identifies the size violation.
            $exception instanceof RequestSizeExceededException => $this->disconnect(
                $exception->getMessage(),
                cause: $exception,
                closeReason: ConnectionObservation::RequestSizeExceeded,
            ),
            // RFC 4511 §4.1.1: a malformed PDU cannot be processed. The recorded event names the specific reason.
            $exception instanceof EncoderException,
            $exception instanceof ProtocolException => $this->disconnect(
                'The message could not be processed.',
                cause: $exception,
                closeReason: ConnectionObservation::ProtocolError,
            ),
            // RFC 4511 §4.4.1: the connection this session depended on is gone, which no result code can answer.
            $exception instanceof LdapConnectionException => $this->disconnect(
                $exception->getMessage(),
                ResultCode::UNAVAILABLE,
                $exception,
                ConnectionObservation::Unavailable,
            ),
            // What kept the session from switching is only for the log.
            $exception instanceof SessionNotResumedException => $this->disconnect(
                self::UNAVAILABLE,
                ResultCode::UNAVAILABLE,
                $exception->getPrevious(),
                ConnectionObservation::Unavailable,
            ),
            // RFC 4511 §4.4.1, with the code a bind as the account would now get.
            $exception instanceof SessionEndedException => $this->disconnect(
                $exception->getMessage(),
                ResultCode::INVALID_CREDENTIALS,
            ),
            default => $this->unexpectedFailure($exception),
        };
    }

    /**
     * Ends the session because the server is going away rather than because anything about it failed.
     *
     * @throws EncoderException
     * @throws ConnectionException
     */
    public function shuttingDown(): void
    {
        $this->disconnectSender->send(
            'The server is shutting down.',
            ResultCode::UNAVAILABLE,
        );
    }

    /**
     * Ends the session because the server can no longer serve it.
     *
     * @throws EncoderException
     * @throws ConnectionException
     */
    public function unavailable(): void
    {
        $this->disconnectSender->send(
            self::UNAVAILABLE,
            ResultCode::UNAVAILABLE,
        );
    }

    /**
     * @throws EncoderException
     * @throws ConnectionException
     */
    private function disconnect(
        string $message = '',
        int $reasonCode = ResultCode::PROTOCOL_ERROR,
        ?Throwable $cause = null,
        ?ConnectionObservation $closeReason = null,
    ): ?ConnectionObservation {
        $this->disconnectSender->send(
            $message,
            $reasonCode,
            $cause,
        );

        return $closeReason;
    }

    /**
     * A timeout has no answer to send.
     */
    private function timedOut(
        ClientTimedOutReason $reason,
        Throwable $exception,
        ConnectionObservation $closeReason,
    ): ConnectionObservation {
        $this->eventLogger->record(
            ServerEvent::ClientTimedOut,
            [
                EventContext::REASON => $reason->value,
                EventContext::REASON_MESSAGE => $exception->getMessage(),
            ],
        );

        return $closeReason;
    }

    /**
     * @throws EncoderException
     * @throws ConnectionException
     */
    private function unexpectedFailure(Throwable $exception): null
    {
        $this->disconnectSender->sendIfConnected(cause: $exception);

        return null;
    }
}
