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

namespace Tests\Support\FreeDSx\Ldap\Server;

use RuntimeException;

use function fclose;
use function fread;
use function microtime;
use function sprintf;
use function stream_set_timeout;
use function stream_socket_accept;
use function stream_socket_server;
use function usleep;

/**
 * Takes connections in and reads what they send without ever answering.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class SilentServer
{
    private const WAIT_SECONDS = 10;

    private const RETRY_MICROSECONDS = 5_000;

    /**
     * @var list<resource>
     */
    private array $connections = [];

    /**
     * @param resource $listener
     */
    private function __construct(private readonly mixed $listener) {}

    public static function listen(int $port): self
    {
        $deadline = microtime(true) + self::WAIT_SECONDS;

        do {
            $listener = @stream_socket_server(
                'tcp://127.0.0.1:' . $port,
                $errorCode,
                $errorMessage,
            );
            if ($listener !== false) {
                return new self($listener);
            }

            // A server that was just killed holds its port for a moment longer.
            usleep(self::RETRY_MICROSECONDS);
        } while (microtime(true) < $deadline);

        throw new RuntimeException(sprintf(
            'The silent server could not listen on port %d: %s',
            $port,
            $errorMessage,
        ));
    }

    /**
     * Returns once a new connection has sent something and waits for its answer.
     */
    public function waitForRequest(): void
    {
        $connection = @stream_socket_accept(
            $this->listener,
            self::WAIT_SECONDS,
        );
        if ($connection === false) {
            throw new RuntimeException('Nothing connected to the silent server.');
        }
        $this->connections[] = $connection;
        stream_set_timeout(
            $connection,
            self::WAIT_SECONDS,
        );

        if ((string) fread($connection, 1) === '') {
            throw new RuntimeException('The connection to the silent server sent nothing.');
        }
    }

    public function close(): void
    {
        foreach ($this->connections as $connection) {
            fclose($connection);
        }
        $this->connections = [];
        fclose($this->listener);
    }
}
