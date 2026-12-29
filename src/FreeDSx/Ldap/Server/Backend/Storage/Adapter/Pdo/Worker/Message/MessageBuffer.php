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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message;

use function strlen;
use function substr;
use function unpack;

/**
 * Collects what was received until it holds a whole message.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class MessageBuffer
{
    private string $received = '';

    public function add(string $bytes): void
    {
        $this->received .= $bytes;
    }

    /**
     * Takes out the next message, or null until all of it was received.
     */
    public function take(): ?Message
    {
        if (strlen($this->received) < Message::HEADER_LENGTH) {
            return null;
        }
        /** @var array{length: int, type: int} $header */
        $header = unpack(
            'Nlength/Ctype',
            $this->received,
        );
        $end = Message::HEADER_LENGTH + $header['length'];

        if (strlen($this->received) < $end) {
            return null;
        }
        $message = new Message(
            $header['type'],
            substr(
                $this->received,
                Message::HEADER_LENGTH,
                $header['length'],
            ),
        );
        $this->received = substr(
            $this->received,
            $end,
        );

        return $message;
    }
}
