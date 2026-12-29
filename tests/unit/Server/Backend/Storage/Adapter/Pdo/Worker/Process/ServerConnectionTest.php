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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Process;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Message;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Operation;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Process\ServerConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Process\ServerGoneException;
use PHPUnit\Framework\TestCase;

use function fclose;
use function fwrite;
use function stream_set_timeout;
use function stream_socket_pair;
use function stream_socket_shutdown;

use const PHP_OS_FAMILY;
use const STREAM_IPPROTO_IP;
use const STREAM_PF_INET;
use const STREAM_PF_UNIX;
use const STREAM_SHUT_WR;
use const STREAM_SOCK_STREAM;

final class ServerConnectionTest extends TestCase
{
    /**
     * @var resource
     */
    private $worker;

    /**
     * @var resource
     */
    private $server;

    private ServerConnection $subject;

    protected function setUp(): void
    {
        $pair = stream_socket_pair(
            PHP_OS_FAMILY === 'Windows' ? STREAM_PF_INET : STREAM_PF_UNIX,
            STREAM_SOCK_STREAM,
            STREAM_IPPROTO_IP,
        );
        self::assertIsArray($pair);
        [$this->worker, $this->server] = $pair;
        stream_set_timeout(
            $this->worker,
            5,
        );
        $this->subject = new ServerConnection($this->worker);
    }

    public function test_opening_a_connection_that_is_not_there_fails_with_the_reason(): void
    {
        self::expectException(ServerGoneException::class);
        self::expectExceptionMessageMatches('/descriptor/');

        ServerConnection::open(99_999);
    }

    public function test_what_the_server_sent_before_it_ended_is_received_first(): void
    {
        fwrite(
            $this->server,
            Message::of(Operation::Begin)->toBytes(),
        );
        fclose($this->server);

        self::assertSame(
            Operation::Begin->value,
            $this->subject->receive()->type,
        );
        self::expectException(ServerGoneException::class);

        $this->subject->receive();
    }

    public function test_sending_fails_on_a_closed_connection(): void
    {
        stream_socket_shutdown(
            $this->worker,
            STREAM_SHUT_WR,
        );

        self::expectException(ServerGoneException::class);

        $this->subject->send('a');
    }
}
