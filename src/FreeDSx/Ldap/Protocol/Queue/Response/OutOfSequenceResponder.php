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

namespace FreeDSx\Ldap\Protocol\Queue\Response;

use FreeDSx\Asn1\Exception\EncoderException;
use FreeDSx\Ldap\Exception\MessageDecodeException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\RequestValidationException;
use FreeDSx\Ldap\Operation\Request\AbandonRequest;
use FreeDSx\Ldap\Operation\Request\CancelRequest;
use FreeDSx\Ldap\Operation\Request\UnbindRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Factory\HandlerId;
use FreeDSx\Ldap\Protocol\Factory\ResponseFactory;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Middleware\CriticalControlValidator;

/**
 * Reads the requests sent behind a stream, buffering them for the dispatcher and refusing those it cannot buffer.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class OutOfSequenceResponder
{
    private const OUT_OF_SEQUENCE = 'Another operation on this connection is still in progress.';

    private const READ_AHEAD_FULL = 'More requests are waiting behind the operation in progress than the server reads ahead.';

    /**
     * Bounds the requests one poll reads, so a client sending them as fast as they are read cannot hold the stream up.
     */
    private const MAX_READS_PER_POLL = 128;

    public function __construct(
        private ServerQueue $queue,
        private EventLogger $eventLogger = new EventLogger(null),
        private ResponseFactory $responseFactory = new ResponseFactory(),
        private CriticalControlValidator $criticalControls = new CriticalControlValidator(),
    ) {}

    /**
     * Drains every waiting request.
     *
     * @return ?LdapMessageRequest The Abandon, Cancel or Unbind that signals the stream.
     * @throws RequestValidationException If a request reuses the stream's message ID.
     * @throws MessageDecodeException If a request has an envelope that parses and a body that does not.
     * @throws EncoderException
     */
    public function signalOrRefuse(int $inFlightMessageId): ?LdapMessageRequest
    {
        while (($message = $this->queue->pollMessage()) !== null) {
            if ($this->consume($message, $inFlightMessageId)) {
                return $message;
            }
        }

        return null;
    }

    /**
     * Reads the requests waiting behind a stream that ends on its own until one signals it, refusing those read-ahead cannot hold.
     *
     * @return ?LdapMessageRequest The Abandon, Cancel or Unbind that signals the stream.
     * @throws RequestValidationException If a request carries an unusable message ID.
     * @throws MessageDecodeException If a request has an envelope that parses and a body that does not.
     * @throws EncoderException
     */
    public function signalOrBuffer(int $inFlightMessageId): ?LdapMessageRequest
    {
        for ($read = 0; $read < self::MAX_READS_PER_POLL; $read++) {
            // Judged before the read, as reading a request holds it against the same budget.
            $isReadAheadFull = $this->queue->isReadAheadPaused();
            $message = $this->queue->readWaitingRequest();

            if ($message === null) {
                return null;
            }
            if ($this->isSignalFor($message, $inFlightMessageId)) {
                return $this->acceptedSignal($message);
            }
            if ($this->bufferOrRefuse($message, $inFlightMessageId, $isReadAheadFull)) {
                return $message;
            }
        }

        return null;
    }

    /**
     * Buffers a request read behind a stream that ends on its own, or refuses it past what read-ahead holds.
     *
     * @return bool Whether it is an unbind, which signals the stream.
     * @throws RequestValidationException If a refused request reuses the stream's message ID.
     * @throws EncoderException
     */
    private function bufferOrRefuse(
        LdapMessageRequest $message,
        int $inFlightMessageId,
        bool $isReadAheadFull,
    ): bool {
        $request = $message->getRequest();

        // Buffered even past what read-ahead holds, as the session still has to end the way an unbind normally ends it.
        if ($request instanceof UnbindRequest || !$isReadAheadFull) {
            $this->queue->bufferReadAhead($message);

            return $request instanceof UnbindRequest;
        }
        $this->assertNotTheStreamMessageId(
            $message,
            $inFlightMessageId,
        );

        // An abandon has no response to refuse it with.
        if (!$request instanceof AbandonRequest) {
            $this->refuse(
                $message,
                ResultCode::BUSY,
                self::READ_AHEAD_FULL,
            );
        }

        return false;
    }

    /**
     * Acts on one waiting request.
     *
     * @return bool Whether it signals the stream
     * @throws RequestValidationException
     * @throws EncoderException
     */
    private function consume(
        LdapMessageRequest $message,
        int $inFlightMessageId,
    ): bool {
        $request = $message->getRequest();
        $this->assertNotTheStreamMessageId(
            $message,
            $inFlightMessageId,
        );

        if ($this->isSignalFor($message, $inFlightMessageId)) {
            return $this->acceptedSignal($message) !== null;
        }

        // The dispatcher still ends the session the way an unbind normally does.
        if ($request instanceof UnbindRequest) {
            $this->queue->requeue($message);

            return true;
        }

        // An abandon has no response to refuse it with.
        if ($request instanceof AbandonRequest) {
            return false;
        }

        // A refused request is never processed.
        $this->refuse(
            $message,
            ResultCode::OPERATIONS_ERROR,
            self::OUT_OF_SEQUENCE,
        );

        return false;
    }

    /**
     * RFC 4511 4.1.1.1: the ID of an operation still in progress cannot be used again.
     *
     * @throws RequestValidationException
     */
    private function assertNotTheStreamMessageId(
        LdapMessageRequest $message,
        int $inFlightMessageId,
    ): void {
        if ($message->getMessageId() === $inFlightMessageId) {
            throw new RequestValidationException(sprintf(
                'The message ID %s is not valid.',
                $inFlightMessageId,
            ));
        }
    }

    /**
     * The signal, or null once a Cancel whose controls its operation would refuse has been answered with that refusal.
     *
     * @throws EncoderException
     */
    private function acceptedSignal(LdapMessageRequest $signal): ?LdapMessageRequest
    {
        $request = $signal->getRequest();

        // Read here instead of dispatched, so it faces the critical-control check its operation would.
        try {
            $this->criticalControls->assertSupportedForRequest(
                $request,
                $request instanceof CancelRequest ? HandlerId::Cancel : HandlerId::Abandon,
                $signal->controls(),
            );
        } catch (OperationException $e) {
            $this->refuseSignal(
                $signal,
                $e,
            );

            return null;
        }

        return $signal;
    }

    /**
     * Records and answers a signal its operation refuses, as the dispatcher would.
     *
     * @throws EncoderException
     */
    private function refuseSignal(
        LdapMessageRequest $signal,
        OperationException $refusal,
    ): void {
        $event = ServerEvent::fromOperationException(
            $refusal,
            ServerEvent::AuthorizationDeniedWrite,
        );

        if ($event !== null) {
            $this->eventLogger->recordFailure(
                $event,
                $refusal,
                message: $signal,
            );
        }
        $this->queue->sendMessage($this->responseFactory->getStandardResponse(
            $signal,
            $refusal->getCode(),
            $refusal->getMessage(),
        ));
    }

    /**
     * Whether the request is an Abandon or Cancel naming the operation in progress.
     */
    private function isSignalFor(
        LdapMessageRequest $message,
        int $inFlightMessageId,
    ): bool {
        $request = $message->getRequest();

        return ($request instanceof AbandonRequest || $request instanceof CancelRequest)
            && $request->getMessageId() === $inFlightMessageId;
    }

    /**
     * Records the refusal and answers the request with the result code, leaving the session as it was.
     *
     * @throws EncoderException
     */
    private function refuse(
        LdapMessageRequest $message,
        int $resultCode,
        string $reason,
    ): void {
        $this->eventLogger->record(
            ServerEvent::OperationRefused,
            [
                EventContext::RESULT_CODE => $resultCode,
                EventContext::REASON => $reason,
            ],
            message: $message,
        );
        $this->queue->sendMessage($this->responseFactory->getStandardResponse(
            $message,
            $resultCode,
            $reason,
        ));
    }
}
