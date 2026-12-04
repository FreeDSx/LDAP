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

use FreeDSx\Ldap\Protocol\LdapMessageRequest;

use function array_column;
use function array_shift;
use function array_splice;
use function array_unshift;
use function count;

/**
 * The requests a connection read ahead of its dispatcher.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ReadAheadBuffer
{
    /**
     * Well above what a pipelining client sends mid-stream, but low enough to bound what one connection can buffer.
     */
    private const MAX_MESSAGES = 128;

    /**
     * Bounds what read-ahead holds by size, as a few large requests decode into far more memory than many small ones.
     */
    private const MAX_BYTES = 65_536;

    /**
     * @var list<array{message: LdapMessageRequest, bytes: int}>
     */
    private array $held = [];

    /**
     * The bytes of the messages held.
     */
    private int $bytes = 0;

    /**
     * Puts a message at the front, so it is taken next.
     */
    public function prepend(LdapMessageRequest $message): void
    {
        array_unshift(
            $this->held,
            ['message' => $message, 'bytes' => 0],
        );
    }

    /**
     * Puts a message behind the ones already held, counting the bytes it was read from.
     */
    public function append(
        LdapMessageRequest $message,
        int $bytes = 0,
    ): void {
        $this->held[] = ['message' => $message, 'bytes' => $bytes];
        $this->bytes += $bytes;
    }

    /**
     * Takes the oldest message, or null when none is held.
     */
    public function take(): ?LdapMessageRequest
    {
        $held = array_shift($this->held);
        if ($held === null) {
            return null;
        }
        $this->bytes -= $held['bytes'];

        return $held['message'];
    }

    /**
     * The messages held, oldest first.
     *
     * @return list<LdapMessageRequest>
     */
    public function messages(): array
    {
        return array_column(
            $this->held,
            'message',
        );
    }

    /**
     * Drops the message wherever it is held, along with the bytes counted for it.
     */
    public function remove(LdapMessageRequest $message): void
    {
        foreach ($this->held as $index => $held) {
            if ($held['message'] !== $message) {
                continue;
            }
            $this->bytes -= $held['bytes'];
            array_splice(
                $this->held,
                $index,
                1,
            );

            return;
        }
    }

    /**
     * Drops every message held, along with the bytes counted for them.
     */
    public function clear(): void
    {
        $this->held = [];
        $this->bytes = 0;
    }

    public function isEmpty(): bool
    {
        return $this->held === [];
    }

    /**
     * Whether the buffer holds as many messages, or as many bytes of them, as read-ahead may.
     */
    public function isFull(): bool
    {
        return count($this->held) >= self::MAX_MESSAGES
            || $this->bytes >= self::MAX_BYTES;
    }
}
