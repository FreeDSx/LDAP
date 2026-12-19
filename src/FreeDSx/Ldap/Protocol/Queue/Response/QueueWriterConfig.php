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

use FreeDSx\Ldap\Exception\InvalidArgumentException;

/**
 * Tells the response writer how to drive a stream; defaults to the fully-batched, unpolled fast path.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class QueueWriterConfig
{
    /**
     * How many messages a polled stream sends between looks for a cancel or abandon.
     */
    public const POLL_INTERVAL = 50;

    /**
     * How many seconds a polled stream may read without sending before it looks for a cancel or abandon.
     */
    public const POLL_SECONDS = 0.25;

    /**
     * @param int $signalInterval poll for a cancel/abandon signal every N messages; 0 disables it.
     * @param bool $flushPerMessage flush the socket after each message instead of the default buffering.
     * @param bool $persistent flags whether the stream ends on its own.
     * @throws InvalidArgumentException
     */
    public function __construct(
        public int $signalInterval = 0,
        public bool $flushPerMessage = false,
        public bool $persistent = false,
    ) {
        if ($this->persistent && $this->signalInterval < 1) {
            throw new InvalidArgumentException('A persistent stream must poll for signals.');
        }
    }

    /**
     * A stream that ends on its own, batched and polled for a cancel or abandon every few messages.
     */
    public static function polled(): self
    {
        return new self(signalInterval: self::POLL_INTERVAL);
    }

    /**
     * How many messages the writer sends at once: one when flushing per message, else up to the poll interval.
     */
    public function chunkSize(): int
    {
        return $this->flushPerMessage
            ? 1
            : max(
                1,
                $this->signalInterval,
            );
    }

    public function mustFlushOrSignal(): bool
    {
        return $this->signalInterval > 0 || $this->flushPerMessage;
    }

    public function isPollDue(int $sinceLastPoll): bool
    {
        return $this->signalInterval > 0 && $sinceLastPoll >= $this->signalInterval;
    }
}
