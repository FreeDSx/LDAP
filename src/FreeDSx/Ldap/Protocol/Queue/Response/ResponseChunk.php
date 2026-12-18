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

use FreeDSx\Ldap\Protocol\LdapMessageResponse;

use function count;

/**
 * The responses a stepped writer has collected and not yet handed to the queue.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ResponseChunk
{
    /**
     * @var list<LdapMessageResponse>
     */
    private array $messages = [];

    public function __construct(private readonly int $size) {}

    public function add(LdapMessageResponse $message): void
    {
        $this->messages[] = $message;
    }

    public function isFull(): bool
    {
        return count($this->messages) >= $this->size;
    }

    public function isEmpty(): bool
    {
        return $this->messages === [];
    }

    /**
     * Empties the chunk, returning what it held.
     *
     * @return list<LdapMessageResponse>
     */
    public function take(): array
    {
        $messages = $this->messages;
        $this->messages = [];

        return $messages;
    }
}
