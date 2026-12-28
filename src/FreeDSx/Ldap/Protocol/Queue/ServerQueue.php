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

namespace FreeDSx\Ldap\Protocol\Queue;

use FreeDSx\Asn1\Exception\EncoderException;
use FreeDSx\Asn1\Exception\PartialPduException;
use FreeDSx\Asn1\Type\AbstractType;
use FreeDSx\Ldap\Exception\MessageDecodeException;
use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\Exception\RequestRefusedException;
use FreeDSx\Ldap\Exception\RequestSizeExceededException;
use FreeDSx\Ldap\Exception\RequestValidationException;
use FreeDSx\Ldap\Exception\UnsolicitedNotificationException;
use FreeDSx\Ldap\Protocol\Decoder\DecodeContext;
use FreeDSx\Ldap\Protocol\Decoder\RequestMessageDecoder;
use FreeDSx\Ldap\Protocol\LdapEncoder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\LdapQueue;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseInterceptor;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ConnectionLease\ConnectionLeaseInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ConnectionLease\NoConnectionLease;
use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Observation\TrafficObservation;
use FreeDSx\Ldap\Server\Metrics\Recorder\NullMetricsRecorder;
use FreeDSx\Socket\Exception\ConnectionException;
use FreeDSx\Socket\Exception\PartialMessageException;
use FreeDSx\Socket\Exception\ReadTimeoutException;
use FreeDSx\Socket\Exception\WriteTimeoutException;
use FreeDSx\Socket\Queue\Message;
use FreeDSx\Socket\SocketInterface;
use Generator;

use function array_shift;
use function is_array;
use function microtime;
use function strlen;

/**
 * The LDAP Queue class for sending and receiving messages for servers.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ServerQueue extends LdapQueue implements ConnectionControl
{
    /**
     * Encoding ahead stops once this many bytes are ready to be written.
     */
    private const MAX_ENCODED_AHEAD = 65536;

    /**
     * The bytes of the message decoded last.
     */
    private int $lastMessageBytes = 0;

    /**
     * The ASN.1 elements of the message decoded last, its nested parts included.
     */
    private int $lastMessageElements = 0;

    /**
     * The protocol operation tag of the message decoded last.
     */
    private int $lastOperationTag = 0;

    /**
     * @var ResponseInterceptor[]
     */
    private readonly array $interceptors;

    private bool $isSending = false;

    private bool $isCloseDeferred = false;

    /**
     * Whether the current read is ahead of the dispatcher and must not wait for room.
     */
    private bool $isReadingAhead = false;

    /**
     * @var LdapMessageResponse[]
     */
    private array $deferredMessages = [];

    /**
     * The message of the failed write that every later write fails with.
     */
    private ?string $writeFailure = null;

    private bool $hasWriteTimedOut = false;

    /**
     * @param ResponseInterceptor[] $interceptors applied to every outgoing response, in order.
     */
    public function __construct(
        SocketInterface $socket,
        private readonly RequestMessageDecoder $messageDecoder,
        private readonly RequestArrival $arrival,
        private readonly LdapEncoder $ldapEncoder = new LdapEncoder(),
        array $interceptors = [],
        private readonly MetricsRecorderInterface $metricsRecorder = new NullMetricsRecorder(),
        private readonly ReadAheadBuffer $readAhead = new ReadAheadBuffer(),
        private readonly DecodeAllocation $decodeAllocation = new DecodeAllocation(),
        private readonly ConnectionLeaseInterface $storageConnection = new NoConnectionLease(),
    ) {
        parent::__construct(
            $socket,
            $this->ldapEncoder,
        );
        $this->interceptors = $interceptors;
    }

    /**
     * @throws ProtocolException
     * @throws UnsolicitedNotificationException
     * @throws ConnectionException
     */
    public function getMessage(?int $id = null): LdapMessageRequest
    {
        $pending = $id === null
            ? $this->readAhead->take()
            : null;

        if ($pending !== null) {
            return $pending;
        }
        // Release the storage connection for now as the client may just sit idle.
        $this->storageConnection->release();

        return $this->readRequest($id);
    }

    /**
     * Returns a message to the front of the queue, so the next read hands it to the dispatcher as usual.
     */
    public function requeue(LdapMessageRequest $message): void
    {
        $this->readAhead->prepend($message);
    }

    /**
     * Holds a message read while peeking for the dispatcher, behind the ones that arrived before it.
     */
    public function buffer(LdapMessageRequest $message): void
    {
        $this->readAhead->append($message);
    }

    /**
     * Reads the next request past those buffered, unheld without room to hold it, or null when none can be read yet.
     *
     * @throws RequestValidationException If the request carries an unusable message ID.
     * @throws MessageDecodeException If the request has an envelope that parses and a body that does not.
     * @throws ConnectionException If the connection ends before the request has arrived.
     */
    public function readWaitingRequest(): ?LdapMessageRequest
    {
        // Reads past anything already buffered; draining that here would re-inspect the same message forever.
        if (!$this->hasPendingData()) {
            return null;
        }

        return $this->readAheadRequest();
    }

    /**
     * Buffers a request just read ahead for the dispatcher, counting the bytes it was read from.
     */
    public function bufferReadAhead(LdapMessageRequest $message): void
    {
        $this->readAhead->append(
            $message,
            $this->lastMessageBytes,
        );
    }

    /**
     * Read-ahead pauses once its buffer is full or the process holds all it may.
     */
    public function isReadAheadPaused(): bool
    {
        return $this->readAhead->isFull()
            || !$this->arrival->hasRoomToReadAhead();
    }

    /**
     * Whether the process holds the request, as one read ahead is not when there was no room for it.
     */
    public function isHeld(LdapMessageRequest $message): bool
    {
        return $this->arrival->isHeld($message);
    }

    /**
     * The requests read ahead for the dispatcher, oldest first.
     *
     * @return list<LdapMessageRequest>
     */
    public function bufferedRequests(): array
    {
        return $this->readAhead->messages();
    }

    /**
     * Drops a request read ahead before the dispatcher reads it.
     */
    public function removeBuffered(LdapMessageRequest $message): void
    {
        $this->readAhead->remove($message);
    }

    /**
     * Takes the next waiting message, buffered ones first, or null when none has arrived.
     *
     * @throws RequestValidationException If the message carries an unusable message ID.
     * @throws MessageDecodeException If the message has an envelope that parses and a body that does not.
     * @throws ConnectionException If the connection ends before the message has arrived.
     */
    public function pollMessage(): ?LdapMessageRequest
    {
        return $this->readAhead->take() ?? $this->readWaitingRequest();
    }

    /**
     * Anything sent while a response is already going out waits for it to finish.
     *
     * @throws EncoderException
     * @throws ConnectionException
     */
    public function sendMessage(LdapMessageResponse ...$response): self
    {
        if ($this->isSending) {
            array_push(
                $this->deferredMessages,
                ...$response,
            );

            return $this;
        }
        $this->isSending = true;

        try {
            $this->sendLdapMessage(array_map(
                $this->applyInterceptors(...),
                $response,
            ));
        } finally {
            $this->isSending = false;
        }
        $this->flushDeferred();

        return $this;
    }

    /**
     * Discards the requests read ahead of the upgrade and releases what they reserved.
     */
    public function encrypt(): static
    {
        $this->arrival->arrived();
        $this->readAhead->clear();
        // The handshake waits for the client too.
        $this->storageConnection->release();
        parent::encrypt();

        return $this;
    }

    public function hasBufferedInput(): bool
    {
        return parent::hasBufferedInput()
            || !$this->readAhead->isEmpty();
    }

    /**
     * Drops what the client sends until it closes the connection or the seconds have passed.
     */
    public function discardInput(float $seconds): void
    {
        $this->storageConnection->release();
        $this->arrival->close();
        $this->readAhead->clear();
        $this->buffer = '';
        $this->toConsume = '';
        $deadline = microtime(true) + $seconds;

        try {
            do {
                $left = $deadline - microtime(true);
            } while ($left > 0 && $this->socket->read($left) !== false);
        } catch (ConnectionException) {
            // The time has passed or the connection is gone.
        }
    }

    /**
     * A close that would truncate a response still going out waits until it has been written.
     */
    public function close(): void
    {
        if ($this->isSending) {
            $this->isCloseDeferred = true;

            return;
        }

        parent::close();
        $this->arrival->close();
    }

    /**
     * Stream an iterable message response set out the socket.
     *
     * @param iterable<LdapMessageResponse> $responses
     * @throws EncoderException
     * @throws ConnectionException when another write already holds the connection.
     */
    public function sendMessages(iterable $responses): self
    {
        // Only a concurrent writer can hold the connection here, and interleaving with it corrupts both.
        if ($this->isSending) {
            throw new ConnectionException('Another write already holds the connection.');
        }
        $this->isSending = true;

        try {
            if (is_array($responses)) {
                $this->sendBatch($responses);
            } else {
                $this->sendLdapMessage($this->interceptLazily($responses));
            }
        } finally {
            $this->isSending = false;
        }

        $this->flushDeferred();

        return $this;
    }

    /**
     * Whether a write has failed on the connection.
     */
    public function hasFailedWrite(): bool
    {
        return $this->writeFailure !== null;
    }

    /**
     * Fails as an earlier write failed, if one did.
     *
     * @throws ConnectionException
     */
    public function throwIfWriteFailed(): void
    {
        if ($this->writeFailure === null) {
            return;
        }

        throw $this->hasWriteTimedOut
            ? new WriteTimeoutException($this->writeFailure)
            : new ConnectionException($this->writeFailure);
    }

    /**
     * A write after a failed one fails at once instead of waiting on the same socket again.
     *
     * @throws ConnectionException
     */
    protected function writeToSocket(string $bytes): void
    {
        $this->throwIfWriteFailed();

        try {
            parent::writeToSocket($bytes);
        } catch (ConnectionException $e) {
            // The exception's trace holds the connection's objects, which would keep its socket open until a GC run.
            $this->writeFailure = $e->getMessage();
            $this->hasWriteTimedOut = $e instanceof WriteTimeoutException;

            throw $e;
        }
    }

    /**
     * Count the LDAP bytes sent for each outgoing response.
     */
    protected function onMessageEncoded(string $encoded): void
    {
        $this->metricsRecorder->record(new TrafficObservation(
            bytesSent: strlen($encoded),
        ));
    }

    /**
     * A request that has begun to arrive must finish within the read timeout, including any wait to be admitted.
     *
     * @throws ConnectionException
     * @throws PartialMessageException when a request read ahead has no room yet to arrive.
     */
    protected function addToAvailableBufferOrFail(): void
    {
        $isRequestArriving = $this->hasBuffer();
        $this->admitArriving();

        if ($this->readBeforeGoingQuiet($isRequestArriving || $this->isReadingAhead)) {
            return;
        }
        $this->readWithin($this->arrival->readTimeout($isRequestArriving));
    }

    /**
     * Count the LDAP bytes received for each decoded request.
     */
    protected function onMessageDecoded(Message $message): void
    {
        $this->arrival->arrived();
        $this->lastMessageBytes = (int) $message->getLastPosition();
        $this->metricsRecorder->record(new TrafficObservation(
            bytesReceived: $this->lastMessageBytes,
        ));
    }

    /**
     * Holds the request to the size the session's bind allows, and records the size a partial one declared.
     *
     * @throws RequestSizeExceededException
     * @throws ProtocolException
     * @throws PartialMessageException
     */
    protected function decode(string $bytes): Message
    {
        $this->arrival->limitDecoding($this->ldapEncoder);
        $this->decodeAllocation->treeStarted();

        try {
            $message = parent::decode($bytes);
        } catch (PartialMessageException $partial) {
            $this->arrival->arriving($this->pduLengthOf($partial));

            throw $partial;
        }
        $this->decodeAllocation->treeEnded();

        return $message;
    }

    /**
     * {@inheritDoc}
     * @throws ProtocolException
     * @throws MessageDecodeException
     */
    protected function constructMessage(Message $message, ?int $id = null): LdapMessageRequest
    {
        $type = $message->getMessage();

        if (!$type instanceof AbstractType) {
            throw new ProtocolException('The message received is invalid.');
        }
        $this->decodeAllocation->buildStarted();

        // The encoder still holds the count from decoding this message, which always runs right before it is built.
        $elements = $this->ldapEncoder->getLastElementCount();
        $nestedParts = new DecodeContext($this->arrival->elementsLeftAfter($elements));
        $request = $this->messageDecoder->decode(
            $type,
            $nestedParts,
        );
        $this->lastMessageElements = $elements + $nestedParts->elementsDecoded();
        $this->lastOperationTag = (int) $type->getChild(1)?->getTagNumber();

        return $request;
    }

    /**
     * Encodes ahead of the writes to free the responses before a slow client has read them.
     *
     * @param array<LdapMessageResponse> $responses Each one is taken off as it is encoded.
     * @throws ProtocolException
     * @throws ConnectionException
     */
    private function sendBatch(array &$responses): void
    {
        while ($responses !== [] && !$this->isCloseDeferred) {
            $this->sendEncoded($this->untilClosed($this->encodeAhead($responses)));
        }
    }

    /**
     * @param array<LdapMessageResponse> $responses Left with those that are not encoded yet.
     * @return list<string>
     * @throws ProtocolException
     */
    private function encodeAhead(array &$responses): array
    {
        $encoded = [];
        $bytes = 0;

        while ($bytes < self::MAX_ENCODED_AHEAD && ($response = array_shift($responses)) !== null) {
            $message = $this->encodeMessage($this->applyInterceptors($response));
            $encoded[] = $message;
            $bytes += strlen($message);
        }

        return $encoded;
    }

    /**
     * @param list<string> $messages
     * @return Generator<string>
     */
    private function untilClosed(array $messages): Generator
    {
        while (!$this->isCloseDeferred && ($message = array_shift($messages)) !== null) {
            yield $message;
        }
    }

    /**
     * Apply each interceptor to a response one message at a time, preserving lazy streaming.
     *
     * @param iterable<LdapMessageResponse> $responses
     * @return Generator<LdapMessageResponse>
     */
    private function interceptLazily(iterable $responses): Generator
    {
        foreach ($responses as $response) {
            if ($this->isCloseDeferred) {
                return;
            }

            yield $this->applyInterceptors($response);
        }
    }

    /**
     * Sends what was held back, then applies a close that waited with it.
     *
     * @throws EncoderException
     */
    private function flushDeferred(): void
    {
        $deferred = $this->deferredMessages;
        $this->deferredMessages = [];

        if ($deferred !== []) {
            $this->sendMessage(...$deferred);
        }
        if (!$this->isCloseDeferred) {
            return;
        }

        $this->isCloseDeferred = false;
        $this->close();
    }

    /**
     * Reads within the time left for a request to arrive, or as long as the idle timeout allows when it is null.
     *
     * @throws ConnectionException
     */
    private function readWithin(?float $timeout): void
    {
        if ($timeout === null) {
            parent::addToAvailableBufferOrFail();

            return;
        }

        try {
            $bytes = $this->socket->read($timeout);
        } catch (ReadTimeoutException $e) {
            $this->arrival->timedOut($e);
        }
        if ($bytes === false) {
            throw new ConnectionException('The connection to the server has been lost.');
        }

        $this->buffer .= $bytes;
    }

    /**
     * Waits briefly for the next request while metrics wait to be sent, sending them if none comes, and says if one came.
     *
     * @throws ConnectionException
     */
    private function readBeforeGoingQuiet(bool $isReadInProgress): bool
    {
        $wait = $this->arrival->quietWait($isReadInProgress);

        if ($wait === null) {
            return false;
        }

        try {
            $bytes = $this->socket->read($wait);
        } catch (ReadTimeoutException) {
            $this->arrival->wentQuiet();

            return false;
        }
        if ($bytes === false) {
            throw new ConnectionException('The connection to the server has been lost.');
        }
        $this->buffer .= $bytes;

        return true;
    }

    /**
     * Reading ahead never waits for room the request in progress on this connection may be holding.
     *
     * @throws PartialMessageException when a request read ahead has no room yet, leaving it buffered for a later read.
     * @throws ConnectionException
     */
    private function admitArriving(): void
    {
        if ($this->isReadingAhead) {
            $this->arrival->admitAtOnce();

            return;
        }

        $this->arrival->admit();
    }

    /**
     * The bytes the partial request declared, known to the ASN.1 decoder once its length has arrived.
     */
    private function pduLengthOf(PartialMessageException $partial): ?int
    {
        $cause = $partial->getPrevious();

        return $cause instanceof PartialPduException
            ? $cause->getPduLength()
            : null;
    }

    private function applyInterceptors(LdapMessageResponse $response): LdapMessageResponse
    {
        foreach ($this->interceptors as $interceptor) {
            $response = $interceptor->intercept($response);
        }

        return $response;
    }

    /**
     * Holding a request only once its decoding is done keeps the request and its ASN.1 out of a refusal's trace.
     *
     * @throws ProtocolException
     * @throws UnsolicitedNotificationException
     * @throws ConnectionException
     * @throws RequestRefusedException when the process has no room to hold a request the dispatcher reads.
     * @throws PartialMessageException when a request read ahead has no room yet to arrive.
     */
    private function readRequest(?int $id): LdapMessageRequest
    {
        $message = $this->getAndValidateMessage($id);
        if (!$message instanceof LdapMessageRequest) {
            throw new ProtocolException(sprintf(
                'Expected an instance of LdapMessageResponse but got: %s',
                get_class($message),
            ));
        }
        // Read once the ASN.1 tree the request was built from has been freed.
        $allocated = $this->decodeAllocation->allocated();
        $isHeld = $this->arrival->hold(
            $message,
            $this->lastMessageBytes,
            $this->lastMessageElements,
            $allocated,
        );
        // A request read ahead is left to the operation in progress to act on or refuse in turn.
        if (!$isHeld && !$this->isReadingAhead) {
            $this->arrival->refuse(
                $message->getMessageId(),
                $this->lastOperationTag,
                $this->arrival->heldSizeOf(
                    $message,
                    $this->lastMessageBytes,
                    $this->lastMessageElements,
                    $allocated,
                ),
            );
        }

        return $message;
    }

    /**
     * Reads a request ahead of the dispatcher, unheld without room to hold it, or null with no room yet to arrive.
     *
     * @throws RequestValidationException when the request uses the message ID the validation middleware would refuse.
     * @throws ProtocolException
     * @throws UnsolicitedNotificationException
     * @throws ConnectionException
     */
    private function readAheadRequest(): ?LdapMessageRequest
    {
        $this->isReadingAhead = true;
        try {
            $message = $this->readRequest(null);
        } catch (PartialMessageException) {
            return null;
        } finally {
            $this->isReadingAhead = false;
        }
        if ($message->getMessageId() === 0) {
            throw new RequestValidationException('The message ID 0 cannot be used in a client request.');
        }

        return $message;
    }
}
