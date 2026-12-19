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

use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Server\Operation\OperationResult;
use Throwable;

use function microtime;

/**
 * Drains a handler's ResponseStream to the queue and resolves its outcome.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ResponseWriter
{
    public function __construct(
        private ServerQueue $queue,
        private SignalPoller $poller,
    ) {}

    public function write(
        ResponseStream $stream,
        int $messageId,
    ): OperationResult {
        if ($stream->writerConfig->mustFlushOrSignal()) {
            $this->arm(
                $stream,
                $messageId,
            );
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

    /**
     * A polled stream's producer can then poll for itself while it reads without sending.
     */
    private function arm(
        ResponseStream $stream,
        int $messageId,
    ): void {
        if ($stream->writerConfig->signalInterval < 1) {
            return;
        }

        $stream->cancellation?->arm(
            $this->poller,
            $messageId,
            $stream->writerConfig,
            microtime(true),
        );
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
            $this->sendHeld(
                $stream,
                $chunk,
            );

            throw $e;
        }

        if (!$chunk->isEmpty() && !self::isSilenced($stream)) {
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
            // RFC 4511 §4.11: nothing more goes out for an abandoned operation, whoever read the Abandon.
            if (self::isSilenced($stream)) {
                $chunk->take();

                continue;
            }
            $chunk->add($message);
            $sincePoll++;

            if ($chunk->isFull()) {
                $this->queue->sendMessages($chunk->take());
            }
            $signalled = $signalled || ($stream->cancellation?->holdsSignal() ?? false);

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
    private function sendHeld(
        ResponseStream $stream,
        ResponseChunk $chunk,
    ): void {
        if ($chunk->isEmpty() || $this->queue->hasFailedWrite() || self::isSilenced($stream)) {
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
        if ($stream->cancellation !== null) {
            $stream->cancellation->poll(microtime(true));

            return $stream->cancellation->holdsSignal();
        }

        return $this->poller->poll(
            $stream->writerConfig,
            $messageId,
        ) !== null;
    }

    /**
     * Nothing more is sent for the stream once an Abandon or Unbind leaves nobody to answer.
     */
    private static function isSilenced(ResponseStream $stream): bool
    {
        return $stream->cancellation?->holdsAbandonOrUnbind() ?? false;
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
}
