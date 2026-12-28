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

namespace Tests\Unit\FreeDSx\Ldap\Protocol;

use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\Operation\Request\ModifyDnRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Request\SaslBindRequest;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Protocol\DisconnectSender;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\Session\SessionEnding;
use FreeDSx\Ldap\Protocol\SessionCloser;
use FreeDSx\Ldap\Protocol\SessionEndPolicy;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Metrics\Observation\ConnectionObservation;
use FreeDSx\Socket\Exception\ConnectionException as SocketException;
use FreeDSx\Socket\Exception\WriteTimeoutException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Throwable;

use function in_array;

final class SessionCloserTest extends TestCase
{
    private ServerQueue&MockObject $mockQueue;

    private SessionCloser $subject;

    /**
     * @var list<string>
     */
    private array $sent = [];

    private ?Throwable $sendFailure = null;

    private bool $isShutdownWhileSending = false;

    protected function setUp(): void
    {
        $this->mockQueue = $this->createMock(ServerQueue::class);
        $this->mockQueue
            ->method('isConnected')
            ->willReturnCallback(fn(): bool => !in_array(
                'close',
                $this->sent,
                true,
            ));
        $this->mockQueue
            ->method('sendMessage')
            ->willReturnCallback(function (LdapMessageResponse ...$responses): ServerQueue {
                if ($this->sendFailure !== null) {
                    throw $this->sendFailure;
                }
                if ($this->isShutdownWhileSending) {
                    $this->isShutdownWhileSending = false;
                    $this->subject->shuttingDown();
                }
                foreach ($responses as $response) {
                    $result = $response->getResponse();
                    $this->sent[] = $result instanceof ExtendedResponse
                        ? 'notice ' . $result->getResultCode() . ': ' . $result->getDiagnosticMessage()
                        : 'response';
                }

                return $this->mockQueue;
            });
        $this->mockQueue
            ->method('close')
            ->willReturnCallback(function (): void {
                $this->sent[] = 'close';
            });
        $this->mockQueue
            ->method('discardInput')
            ->willReturnCallback(function (): void {
                $this->sent[] = 'discard';
            });
        $eventLogger = new EventLogger(null);

        $this->subject = new SessionCloser(
            $this->mockQueue,
            new SessionEndPolicy(
                new DisconnectSender(
                    $this->mockQueue,
                    $eventLogger,
                ),
                $eventLogger,
            ),
            new SessionEnding(),
        );
    }

    public function test_a_shutdown_with_no_request_processed_sends_its_notice_and_closes_at_once(): void
    {
        $this->subject->shuttingDown();

        self::assertSame(
            ['notice 52: The server is shutting down.', 'close'],
            $this->sent,
        );
    }

    public function test_an_unavailable_end_with_no_request_processed_sends_its_notice_and_closes_at_once(): void
    {
        $this->subject->unavailable();

        self::assertSame(
            ['notice 52: The server is unavailable.', 'close'],
            $this->sent,
        );
    }

    public function test_a_shutdown_while_a_request_is_processed_is_held_until_it_is_released(): void
    {
        $this->subject->holdFor($this->modifyDnMessage());
        $this->subject->shuttingDown();
        $heldUntilReleased = $this->sent;
        $this->subject->releaseHeld();

        self::assertSame(
            [
                [],
                ['notice 52: The server is shutting down.', 'close'],
            ],
            [
                $heldUntilReleased,
                $this->sent,
            ],
        );
    }

    public function test_an_unavailable_end_while_a_request_is_processed_is_released_as_unavailable(): void
    {
        $this->subject->holdFor($this->modifyDnMessage());
        $this->subject->unavailable();
        $this->subject->releaseHeld();

        self::assertSame(
            ['notice 52: The server is unavailable.', 'close'],
            $this->sent,
        );
    }

    /**
     * @return array<string, array{RequestInterface}>
     */
    public static function waitsOnTheClientProvider(): array
    {
        return [
            'a search' => [new SearchRequest(Filters::present('objectClass'))],
            'a SASL bind' => [new SaslBindRequest('SCRAM-SHA-256')],
        ];
    }

    #[DataProvider('waitsOnTheClientProvider')]
    public function test_a_shutdown_while_a_request_that_may_wait_on_the_client_is_processed_is_sent_at_once(
        RequestInterface $request,
    ): void {
        $this->subject->holdFor(new LdapMessageRequest(
            1,
            $request,
        ));
        $this->subject->shuttingDown();

        self::assertSame(
            ['notice 52: The server is shutting down.', 'close'],
            $this->sent,
        );
    }

    public function test_a_held_end_is_not_sent_when_the_request_closed_the_session_itself(): void
    {
        $this->subject->holdFor($this->modifyDnMessage());
        $this->subject->shuttingDown();
        $this->mockQueue->close();
        $this->subject->releaseHeld();

        self::assertSame(
            ['close'],
            $this->sent,
        );
    }

    public function test_a_failure_replaces_an_end_held_for_the_request_it_broke(): void
    {
        $this->subject->holdFor($this->modifyDnMessage());
        $this->subject->shuttingDown();
        $this->subject->failed(new ProtocolException('The PDU is malformed.'));
        $this->subject->releaseHeld();

        self::assertSame(
            ['notice 2: The message could not be processed.'],
            $this->sent,
        );
    }

    public function test_a_client_told_why_its_session_failed_may_close_the_connection_first(): void
    {
        $this->subject->failed(new ProtocolException('The PDU is malformed.'));
        $this->subject->close();

        self::assertSame(
            ['notice 2: The message could not be processed.', 'discard', 'close'],
            $this->sent,
        );
    }

    public function test_a_shutdown_held_for_a_request_that_then_fails_closes_without_waiting_for_the_client(): void
    {
        $this->subject->holdFor($this->modifyDnMessage());
        $this->subject->shuttingDown();
        $this->subject->failed(new ProtocolException('The PDU is malformed.'));
        $this->subject->close();

        self::assertSame(
            ['notice 2: The message could not be processed.', 'close'],
            $this->sent,
        );
    }

    public function test_a_shutdown_after_the_client_was_told_why_its_session_failed_closes_without_a_second_notice(): void
    {
        $this->subject->failed(new ProtocolException('The PDU is malformed.'));
        $this->subject->shuttingDown();
        $this->subject->close();

        self::assertSame(
            ['notice 2: The message could not be processed.', 'close'],
            $this->sent,
        );
    }

    public function test_a_shutdown_while_the_client_is_told_why_its_session_failed_closes_only_after_that_notice(): void
    {
        $this->isShutdownWhileSending = true;

        $this->subject->failed(new ProtocolException('The PDU is malformed.'));
        $this->subject->close();

        self::assertSame(
            ['notice 2: The message could not be processed.', 'close'],
            $this->sent,
        );
    }

    public function test_a_session_that_did_not_fail_is_closed_at_once(): void
    {
        $this->subject->close();

        self::assertSame(
            ['close'],
            $this->sent,
        );
    }

    public function test_a_connection_that_failed_is_not_read_again(): void
    {
        $this->subject->failed(new SocketException('The connection was lost.'));
        $this->subject->close();

        self::assertSame(
            ['close'],
            $this->sent,
        );
    }

    public function test_a_client_that_took_no_notice_is_not_read_again(): void
    {
        $this->mockQueue
            ->method('hasFailedWrite')
            ->willReturn(true);

        $this->subject->failed(new ProtocolException('The PDU is malformed.'));
        $this->subject->close();

        self::assertSame(
            ['close'],
            $this->sent,
        );
    }

    public function test_a_shutdown_after_the_held_request_was_released_is_sent_at_once(): void
    {
        $this->subject->holdFor($this->modifyDnMessage());
        $this->subject->releaseHeld();
        $this->subject->shuttingDown();

        self::assertSame(
            ['notice 52: The server is shutting down.', 'close'],
            $this->sent,
        );
    }

    public function test_a_shutdown_notice_that_fails_still_closes_the_queue(): void
    {
        $this->sendFailure = new WriteTimeoutException('The write operation timed out after 30 seconds.');
        $this->mockQueue
            ->expects(self::once())
            ->method('close');
        $this->expectException(WriteTimeoutException::class);

        $this->subject->shuttingDown();
    }

    public function test_an_unavailable_notice_that_fails_still_closes_the_queue(): void
    {
        $this->sendFailure = new WriteTimeoutException('The write operation timed out after 30 seconds.');
        $this->mockQueue
            ->expects(self::once())
            ->method('close');
        $this->expectException(WriteTimeoutException::class);

        $this->subject->unavailable();
    }

    public function test_a_failure_whose_notice_stalls_ends_the_session_as_a_write_timeout(): void
    {
        $this->sendFailure = new WriteTimeoutException('The write operation timed out after 30 seconds.');

        self::assertSame(
            ConnectionObservation::WriteTimeout,
            $this->subject->failed(new ProtocolException('The PDU is malformed.')),
        );
    }

    private function modifyDnMessage(): LdapMessageRequest
    {
        return new LdapMessageRequest(
            1,
            new ModifyDnRequest(
                'cn=a,dc=bar',
                'cn=b',
                true,
            ),
        );
    }
}
