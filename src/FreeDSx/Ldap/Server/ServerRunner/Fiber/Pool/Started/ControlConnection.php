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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Started;

use FreeDSx\Socket\Exception\ConnectionException;
use FreeDSx\Socket\Io\BlockingIo;
use FreeDSx\Socket\Io\IoInterface;
use FreeDSx\Socket\SharedSocket;
use FreeDSx\Socket\Socket;
use FreeDSx\Socket\SocketInterface;
use FreeDSx\Socket\SocketOptions;

use function error_clear_last;
use function error_get_last;
use function sprintf;
use function str_contains;
use function stream_socket_pair;
use function substr;

use const STREAM_PF_INET;
use const STREAM_SOCK_STREAM;

/**
 * The connection between a pool and one of the processes it started.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ControlConnection
{
    private string $received = '';

    /**
     * @param ?resource $otherEnd Kept open by the pool since closing its copy would end the connection on Windows.
     */
    public function __construct(
        private readonly SocketInterface $socket,
        private $otherEnd = null,
    ) {}

    /**
     * Opens a connection that the pool can share with a process.
     *
     * @throws ConnectionException
     */
    public static function create(): self
    {
        error_clear_last();
        $pair = @stream_socket_pair(
            STREAM_PF_INET,
            STREAM_SOCK_STREAM,
            0,
        );
        if ($pair === false) {
            throw new ConnectionException(sprintf(
                'Unable to open a connection to another process: %s',
                error_get_last()['message'] ?? 'unknown error',
            ));
        }

        return new self(
            self::socketOver(
                $pair[0],
                new BlockingIo(),
            ),
            $pair[1],
        );
    }

    /**
     * Opens the end that the pool shared with this process.
     *
     * @throws ConnectionException
     */
    public static function open(
        string $id,
        IoInterface $io,
    ): self {
        return new self(self::socketOver(
            SharedSocket::open($id),
            $io,
        ));
    }

    /**
     * Lets a process open the other end.
     *
     * @throws ConnectionException
     */
    public function shareWith(int $processId): SharedSocket
    {
        return SharedSocket::forProcess(
            $processId,
            $this->otherEnd ?? throw new ConnectionException('Only the pool can share the connection.'),
        );
    }

    /**
     * Does nothing once the other process is gone.
     */
    public function send(ControlMessage $message): void
    {
        try {
            $this->socket->write($message->value);
        } catch (ConnectionException) {
        }
    }

    /**
     * Waits for the next message.
     *
     * @return ?ControlMessage null once the other process is gone or this end was closed
     */
    public function receive(): ?ControlMessage
    {
        try {
            while ($this->received === '') {
                $bytes = $this->socket->read();
                if ($bytes === false) {
                    return null;
                }
                $this->received = $bytes;
            }
        } catch (ConnectionException) {
            return null;
        }
        $message = ControlMessage::from($this->received[0]);
        $this->received = substr(
            $this->received,
            1,
        );

        return $message;
    }

    /**
     * Whether the message is among those that have arrived, without waiting for it.
     */
    public function hasReceived(ControlMessage $message): bool
    {
        $this->received .= $this->socket->readAvailable();

        return str_contains(
            $this->received,
            $message->value,
        );
    }

    public function close(): void
    {
        $this->socket->close();
        $this->otherEnd = null;
    }

    /**
     * @param resource $stream
     */
    private static function socketOver(
        $stream,
        IoInterface $io,
    ): SocketInterface {
        return new Socket(
            $stream,
            // The next message can take any time.
            (new SocketOptions())
                ->setIo($io)
                ->setTimeoutRead(0),
        );
    }
}
