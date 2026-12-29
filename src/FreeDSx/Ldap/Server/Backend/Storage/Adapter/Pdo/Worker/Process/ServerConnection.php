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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Process;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Message;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\MessageBuffer;

use function error_get_last;
use function fopen;
use function fread;
use function fwrite;
use function sprintf;
use function stream_set_read_buffer;
use function substr;

/**
 * The connection of a query worker to the server that started it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ServerConnection
{
    private const READ_SIZE = 65_536;

    private readonly MessageBuffer $received;

    /**
     * @param resource $socket
     */
    public function __construct(private $socket)
    {
        $this->received = new MessageBuffer();
        stream_set_read_buffer(
            $socket,
            0,
        );
    }

    /**
     * Opens the connection that this process was started with.
     *
     * @throws ServerGoneException
     */
    public static function open(int $descriptor = 0): self
    {
        $socket = @fopen(
            'php://fd/' . $descriptor,
            'r+b',
        );
        if ($socket === false) {
            throw new ServerGoneException(sprintf(
                'Could not open the connection to the server: %s',
                error_get_last()['message'] ?? 'unknown error',
            ));
        }

        return new self($socket);
    }

    /**
     * @throws ServerGoneException
     */
    public function receive(): Message
    {
        while (($message = $this->received->take()) === null) {
            $bytes = @fread(
                $this->socket,
                self::READ_SIZE,
            );
            if ($bytes === false || $bytes === '') {
                throw new ServerGoneException('There is no server left to receive from.');
            }
            $this->received->add($bytes);
        }

        return $message;
    }

    /**
     * @throws ServerGoneException
     */
    public function send(string $bytes): void
    {
        while ($bytes !== '') {
            $written = @fwrite(
                $this->socket,
                $bytes,
            );
            if ($written === false || $written === 0) {
                throw new ServerGoneException('There is no server left to send to.');
            }
            $bytes = substr(
                $bytes,
                $written,
            );
        }
    }
}
