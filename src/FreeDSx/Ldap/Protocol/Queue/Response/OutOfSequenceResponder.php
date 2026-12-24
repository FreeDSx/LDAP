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
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\OperationAuditor;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Middleware\Control\CriticalControlValidator;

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
        private ServerAuthorization $authorization,
        private EventLogger $eventLogger = new EventLogger(null),
        private OperationAuditor $auditor = new OperationAuditor(new EventLogger(null)),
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
     * Finds the signal for a stream that ends on its own among the requests read ahead, then among those waiting.
     *
     * @return ?LdapMessageRequest The Abandon, Cancel or Unbind that signals the stream.
     * @throws RequestValidationException If a request carries an unusable message ID.
     * @throws MessageDecodeException If a request has an envelope that parses and a body that does not.
     * @throws EncoderException
     */
    public function signalOrBuffer(int $inFlightMessageId): ?LdapMessageRequest
    {
        return $this->bufferedSignalFor($inFlightMessageId)
            ?? $this->readUntilSignal($inFlightMessageId);
    }

    /**
     * An Abandon or Cancel read ahead for the stream before it began, taken from the buffer, or an Unbind left in it.
     *
     * @throws RequestValidationException If the Abandon or Cancel reuses the stream's message ID.
     * @throws EncoderException
     */
    private function bufferedSignalFor(int $inFlightMessageId): ?LdapMessageRequest
    {
        foreach ($this->queue->bufferedRequests() as $message) {
            if ($message->getRequest() instanceof UnbindRequest) {
                return $message;
            }
            if ($this->isSignalFor($message, $inFlightMessageId)) {
                $this->assertNotTheStreamMessageId(
                    $message->getMessageId(),
                    $inFlightMessageId,
                );
                $this->queue->removeBuffered($message);

                return $this->acceptedSignal($message);
            }
        }

        return null;
    }

    /**
     * Reads the requests waiting behind the stream until one signals it, refusing those read-ahead cannot hold.
     *
     * @throws RequestValidationException If a request carries an unusable message ID.
     * @throws MessageDecodeException If a request has an envelope that parses and a body that does not.
     * @throws EncoderException
     */
    private function readUntilSignal(int $inFlightMessageId): ?LdapMessageRequest
    {
        for ($read = 0; $read < self::MAX_READS_PER_POLL; $read++) {
            // Judged before the read, as reading a request holds it against the same budget.
            $isReadAheadFull = $this->queue->isReadAheadPaused();
            $message = $this->readWaiting(
                $inFlightMessageId,
                $isReadAheadFull,
            );

            if ($message === null) {
                return null;
            }
            if ($this->isSignalFor($message, $inFlightMessageId)) {
                return $this->acceptedSignal($message);
            }
            if ($this->bufferOrRefuse($message, $isReadAheadFull)) {
                return $message;
            }
        }

        return null;
    }

    /**
     * Reads the next waiting request, or returns null when none has arrived or the one read could not be decoded.
     *
     * @throws RequestValidationException If the request carries an unusable message ID.
     * @throws MessageDecodeException If the request has an envelope that parses and a body that does not.
     * @throws EncoderException
     */
    private function readWaiting(
        int $inFlightMessageId,
        bool $isReadAheadFull,
    ): ?LdapMessageRequest {
        try {
            $message = $this->queue->readWaitingRequest();
        } catch (MessageDecodeException $e) {
            $this->refuseUndecodable(
                $e,
                $inFlightMessageId,
                $isReadAheadFull,
            );

            return null;
        }
        if ($message !== null) {
            $this->assertNotTheStreamMessageId(
                $message->getMessageId(),
                $inFlightMessageId,
            );
        }

        return $message;
    }

    /**
     * Buffers a request read behind a stream that ends on its own, or refuses it when read-ahead cannot hold it.
     *
     * @return bool Whether it is an unbind, which signals the stream.
     * @throws EncoderException
     */
    private function bufferOrRefuse(
        LdapMessageRequest $message,
        bool $isReadAheadFull,
    ): bool {
        $request = $message->getRequest();

        // Buffered even past what read-ahead holds, as the session still has to end the way an unbind normally ends it.
        if ($request instanceof UnbindRequest) {
            $this->queue->bufferReadAhead($message);

            return true;
        }
        if (!$isReadAheadFull && $this->queue->isHeld($message)) {
            $this->queue->bufferReadAhead($message);

            return false;
        }

        // An abandon has no response to refuse it with.
        if ($request instanceof AbandonRequest) {
            $this->recordRefusal(
                $message,
                ResultCode::BUSY,
                self::READ_AHEAD_FULL,
            );

            return false;
        }
        $this->refuse(
            $message,
            ResultCode::BUSY,
            self::READ_AHEAD_FULL,
        );

        return false;
    }

    /**
     * Refuses an undecodable request past what read-ahead holds as busy, leaving others to decode failure handling.
     *
     * @throws MessageDecodeException When the request is not refused here.
     * @throws RequestValidationException If the request reuses the stream's message ID.
     * @throws EncoderException
     */
    private function refuseUndecodable(
        MessageDecodeException $undecodable,
        int $inFlightMessageId,
        bool $isReadAheadFull,
    ): void {
        $this->assertNotTheStreamMessageId(
            $undecodable->getMessageId(),
            $inFlightMessageId,
        );
        $response = $this->busyResponseFor(
            $undecodable,
            $isReadAheadFull,
        );
        if ($response === null) {
            throw $undecodable;
        }

        $this->eventLogger->record(
            ServerEvent::OperationRefused,
            [
                EventContext::MESSAGE_ID => $undecodable->getMessageId(),
                EventContext::RESULT_CODE => ResultCode::BUSY,
                EventContext::REASON => self::READ_AHEAD_FULL,
            ],
        );
        $this->queue->sendMessage($response);
    }

    /**
     * The busy response for an undecodable request past what read-ahead holds, or null when it is not refused here.
     */
    private function busyResponseFor(
        MessageDecodeException $undecodable,
        bool $isReadAheadFull,
    ): ?LdapMessageResponse {
        // A response on the reserved message ID 0 would read as an unsolicited notification.
        if (!$isReadAheadFull || $undecodable->getMessageId() === 0) {
            return null;
        }

        return $this->responseFactory->getDecodeFailureResponse(
            $undecodable->getMessageId(),
            $undecodable->getProtocolOpTag(),
            self::READ_AHEAD_FULL,
            ResultCode::BUSY,
        );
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
            $message->getMessageId(),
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
        int $messageId,
        int $inFlightMessageId,
    ): void {
        if ($messageId === $inFlightMessageId) {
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
        $this->auditor->recordFailure(
            $signal,
            $refusal,
            $this->authorization->getToken(),
        );
        $this->queue->sendMessage($this->responseFactory->getStandardResponse(
            $signal,
            $refusal->getCode(),
            $refusal->getDiagnostic(),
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
        $this->recordRefusal(
            $message,
            $resultCode,
            $reason,
        );
        $this->queue->sendMessage($this->responseFactory->getStandardResponse(
            $message,
            $resultCode,
            $reason,
        ));
    }

    private function recordRefusal(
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
    }
}
