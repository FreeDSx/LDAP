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

use FreeDSx\Ldap\Exception\MessageDecodeException;
use FreeDSx\Ldap\Protocol\DecodeFailureOutcome;
use FreeDSx\Ldap\Protocol\DecodeFailureResponder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Server\Operation\OperationResult;
use Throwable;

/**
 * Drains a handler's ResponseStream to the queue and resolves its outcome.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ResponseWriter
{
    public function __construct(
        private ServerQueue $queue,
        private DecodeFailureResponder $decodeFailures,
        private OutOfSequenceResponder $outOfSequence,
    ) {}

    public function write(
        ResponseStream $stream,
        int $messageId,
    ): OperationResult {
        if ($stream->writerConfig->mustFlushOrSignal()) {
            $this->step(
                $stream,
                $messageId,
            );
        } else {
            $this->queue->sendMessages($stream->messages);
        }

        // Post-write connection side effect (e.g. StartTLS encrypt) — the bytes are on the wire now.
        if ($stream->onComplete !== null) {
            ($stream->onComplete)($this->queue);
        }

        return $stream->outcome();
    }

    private function step(
        ResponseStream $stream,
        int $messageId,
    ): void {
        try {
            $this->drain(
                $stream,
                $messageId,
            );
        } finally {
            $this->keepUnobservedCancel($stream);
        }
    }

    private function drain(
        ResponseStream $stream,
        int $messageId,
    ): void {
        $chunk = new ResponseChunk($stream->writerConfig->chunkSize());

        try {
            $this->stepThrough(
                $stream,
                $messageId,
                $chunk,
            );
        } catch (Throwable $e) {
            // What the producer made before it failed still goes out ahead of the result answering the failure.
            $this->sendHeld($chunk);

            throw $e;
        }

        if (!$chunk->isEmpty()) {
            $this->queue->sendMessages($chunk->take());
        }
    }

    private function stepThrough(
        ResponseStream $stream,
        int $messageId,
        ResponseChunk $chunk,
    ): void {
        $sincePoll = 0;
        $signalled = false;

        // The producer reads the offered signal from the Cancellation token when foreach resumes it.
        foreach ($stream->generator() as $message) {
            $chunk->add($message);
            $sincePoll++;

            if ($chunk->isFull()) {
                $this->queue->sendMessages($chunk->take());
            }

            // A producer holding a signal is winding down, so a later Abandon or Cancel is left for the dispatcher.
            if (!$signalled && $stream->writerConfig->isPollDue($sincePoll)) {
                $sincePoll = 0;
                $signalled = $this->offerSignal(
                    $stream,
                    $messageId,
                );
            }
        }
    }

    /**
     * Sends what the chunk still holds, unless a write on the connection has already failed.
     */
    private function sendHeld(ResponseChunk $chunk): void
    {
        if ($chunk->isEmpty() || $this->queue->hasFailedWrite()) {
            return;
        }

        $this->queue->sendMessages($chunk->take());
    }

    /**
     * Offers the polled signal to the producer, reporting whether there was one.
     */
    private function offerSignal(
        ResponseStream $stream,
        int $messageId,
    ): bool {
        $signal = $this->pollForSignal(
            $stream->writerConfig,
            $messageId,
        );
        $stream->cancellation?->offer($signal);

        return $signal !== null;
    }

    /**
     * A Cancel the stream ended without looking at is answered by the dispatcher, as one arriving afterwards would be.
     */
    private function keepUnobservedCancel(ResponseStream $stream): void
    {
        $cancel = $stream->cancellation?->unobservedCancel();
        if ($cancel === null) {
            return;
        }

        $this->queue->buffer($cancel);
    }

    /**
     * A request behind a persistent stream is refused at once, and one behind any other waits for it to end unless read-ahead is full.
     *
     * @throws MessageDecodeException When the message cannot be answered at all.
     */
    private function pollForSignal(
        QueueWriterConfig $config,
        int $messageId,
    ): ?LdapMessageRequest {
        try {
            return $config->persistent
                ? $this->outOfSequence->signalOrRefuse($messageId)
                : $this->outOfSequence->signalOrBuffer($messageId);
        } catch (MessageDecodeException $e) {
            if ($this->decodeFailures->answer($e) !== DecodeFailureOutcome::Unanswerable) {
                return null;
            }

            throw $e;
        }
    }
}
