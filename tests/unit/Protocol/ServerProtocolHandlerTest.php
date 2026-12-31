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

use Closure;
use FreeDSx\Asn1\Exception\EncoderException;
use FreeDSx\Ldap\Container\OpenedSession;
use FreeDSx\Ldap\Exception\MessageDecodeException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\Exception\RequestSizeExceededException;
use FreeDSx\Ldap\Exception\RequestValidationException;
use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Request\ModifyDnRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Request\SaslBindRequest;
use FreeDSx\Ldap\Operation\Request\SimpleBindRequest;
use FreeDSx\Ldap\Operation\Response\BindResponse;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\Response\ModifyDnResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\DecodeFailureResponder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\DisconnectSender;
use FreeDSx\Ldap\Protocol\RequestDispatcher;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler;
use FreeDSx\Ldap\Protocol\SessionCloser;
use FreeDSx\Ldap\Protocol\Session\NoSessionTeardown;
use FreeDSx\Ldap\Protocol\Session\SessionEnding;
use FreeDSx\Ldap\Protocol\Session\SessionIdentity;
use FreeDSx\Ldap\Protocol\Session\SessionResumerInterface;
use FreeDSx\Ldap\Protocol\Session\SessionTeardownInterface;
use FreeDSx\Ldap\Protocol\Session\SwitchableDispatcher;
use FreeDSx\Ldap\Protocol\SessionEndPolicy;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\OperationAuditor;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Metrics\Observation\ConnectionObservation;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareHandlerInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\Operation\OperationOutcomeResult;
use FreeDSx\Ldap\Server\Operation\OperationResult;
use FreeDSx\Socket\Exception\ConnectionException;
use FreeDSx\Socket\Exception\IdleTimeoutException;
use FreeDSx\Socket\Exception\WriteTimeoutException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Middleware\CallbackMiddlewareHandler;
use Tests\Support\FreeDSx\Ldap\Middleware\StubMiddlewareHandler;
use Tests\Support\FreeDSx\Ldap\Middleware\ThrowingMiddlewareHandler;
use WeakReference;

final class ServerProtocolHandlerTest extends TestCase
{
    private ServerQueue&MockObject $mockQueue;

    /**
     * @var list<int>
     */
    private array $dispatched = [];

    /**
     * @var list<int|string>
     */
    private array $sent = [];

    protected function setUp(): void
    {
        $this->mockQueue = $this->createMock(ServerQueue::class);
        $this->mockQueue
            ->method('isConnected')
            ->willReturn(true);
        $this->mockQueue
            ->method('sendMessage')
            ->willReturnSelf();
    }

    public function test_it_delegates_each_message_to_the_request_pipeline(): void
    {
        $this->queueReturns([
            new LdapMessageRequest(1, new ModifyDnRequest('cn=foo,dc=bar', 'cn=bar', true)),
        ]);

        $this->mockQueue
            ->expects(self::never())
            ->method('sendMessage');

        $this->handlerWith(new StubMiddlewareHandler(OperationOutcomeResult::succeeded()))
            ->handle();
    }

    public function test_a_request_validation_failure_sends_a_notice_of_disconnect(): void
    {
        $this->queueReturns([
            new LdapMessageRequest(1, new ModifyDnRequest('cn=foo,dc=bar', 'cn=bar', true)),
        ]);

        $this->mockQueue
            ->expects(self::once())
            ->method('sendMessage')
            ->with(self::equalTo(new LdapMessageResponse(
                0,
                new ExtendedResponse(
                    new LdapResult(
                        ResultCode::PROTOCOL_ERROR,
                        '',
                        'The message ID 1 is not valid.',
                    ),
                    ExtendedResponse::OID_NOTICE_OF_DISCONNECTION,
                ),
            )));

        $this->handlerWith(new ThrowingMiddlewareHandler(
            new RequestValidationException('The message ID 1 is not valid.'),
        ))->handle();
    }

    public function test_a_pre_pipeline_operation_error_is_answered_and_the_session_stays_open(): void
    {
        $captured = [];
        $this->mockQueue
            ->method('sendMessage')
            ->willReturnCallback(function (LdapMessageResponse $response) use (&$captured): ServerQueue {
                $captured[] = $response;

                return $this->mockQueue;
            });
        $this->queueReturns([
            new LdapMessageRequest(1, new ModifyDnRequest('cn=a,dc=bar', 'cn=b', true)),
            new LdapMessageRequest(2, new ModifyDnRequest('cn=c,dc=bar', 'cn=d', true)),
        ]);

        $this->handlerWith(new ThrowingMiddlewareHandler(new OperationException(
            'Authentication required.',
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
        )))->handle();

        // Both messages were answered — the connection was not torn down after the first failure.
        self::assertEquals(
            [
                new LdapMessageResponse(1, new ModifyDnResponse(
                    ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                    '',
                    'Authentication required.',
                )),
                new LdapMessageResponse(2, new ModifyDnResponse(
                    ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                    '',
                    'Authentication required.',
                )),
            ],
            $captured,
        );
    }

    public function test_a_bind_that_finds_the_storage_unavailable_is_answered_and_the_session_stays_open(): void
    {
        $captured = [];
        $this->mockQueue
            ->method('sendMessage')
            ->willReturnCallback(function (LdapMessageResponse $response) use (&$captured): ServerQueue {
                $captured[] = $response;

                return $this->mockQueue;
            });
        $this->queueReturns([
            new LdapMessageRequest(
                1,
                new SimpleBindRequest(
                    'cn=a,dc=bar',
                    'secret',
                ),
            ),
            new LdapMessageRequest(
                2,
                new SimpleBindRequest(
                    'cn=a,dc=bar',
                    'secret',
                ),
            ),
        ]);

        $this->handlerWith(new ThrowingMiddlewareHandler(
            new StorageIoException('The connection to the database was lost.'),
        ))->handle();

        self::assertEquals(
            [
                new LdapMessageResponse(
                    1,
                    new BindResponse(new LdapResult(
                        ResultCode::UNAVAILABLE,
                        '',
                        'The backend storage is currently unavailable.',
                    )),
                ),
                new LdapMessageResponse(
                    2,
                    new BindResponse(new LdapResult(
                        ResultCode::UNAVAILABLE,
                        '',
                        'The backend storage is currently unavailable.',
                    )),
                ),
            ],
            $captured,
        );
    }

    public function test_an_unrecoverable_failure_above_the_writer_still_ends_the_session(): void
    {
        $captured = [];
        $this->mockQueue
            ->method('sendMessage')
            ->willReturnCallback(function (LdapMessageResponse $response) use (&$captured): ServerQueue {
                $captured[] = $response->getMessageId();

                return $this->mockQueue;
            });
        $this->queueReturns([
            new LdapMessageRequest(
                1,
                new SimpleBindRequest(
                    'cn=a,dc=bar',
                    'secret',
                ),
            ),
            new LdapMessageRequest(
                2,
                new SimpleBindRequest(
                    'cn=a,dc=bar',
                    'secret',
                ),
            ),
        ]);

        $this->handlerWith(new ThrowingMiddlewareHandler(new ProtocolException('The PDU is malformed.')))
            ->handle();

        self::assertSame(
            [0],
            $captured,
        );
    }

    public function test_it_sends_a_notice_of_disconnect_on_a_protocol_exception_from_the_message_queue(): void
    {
        $this->mockQueue
            ->method('getMessage')
            ->willThrowException(new ProtocolException());

        $this->expectNoticeOfDisconnect('The message could not be processed.');

        $closeReason = $this->handlerWith(new StubMiddlewareHandler(OperationOutcomeResult::succeeded()))
            ->handle();

        self::assertSame(
            ConnectionObservation::ProtocolError,
            $closeReason,
        );
    }

    public function test_a_request_size_exceeded_is_recorded_and_sends_a_notice_of_disconnect(): void
    {
        $recordingLogger = new RecordingLogger();
        $this->mockQueue
            ->method('getMessage')
            ->willThrowException(new RequestSizeExceededException('too big'));

        $this->expectNoticeOfDisconnect('too big');

        $closeReason = $this->handlerWith(
            new StubMiddlewareHandler(OperationOutcomeResult::succeeded()),
            new EventLogger($recordingLogger, EventLogPolicy::default()),
        )->handle();

        self::assertSame(
            ConnectionObservation::RequestSizeExceeded,
            $closeReason,
        );
        $record = $this->findRecord($recordingLogger, ServerEvent::NoticeOfDisconnectSent);
        self::assertSame(
            RequestSizeExceededException::class,
            $record['context']['exception_class'],
        );
    }

    public function test_it_sends_a_notice_of_disconnect_on_an_encoder_exception_from_the_message_queue(): void
    {
        $this->mockQueue
            ->method('getMessage')
            ->willThrowException(new EncoderException());

        $this->expectNoticeOfDisconnect('The message could not be processed.');

        $closeReason = $this->handlerWith(new StubMiddlewareHandler(OperationOutcomeResult::succeeded()))
            ->handle();

        self::assertSame(
            ConnectionObservation::ProtocolError,
            $closeReason,
        );
    }

    public function test_it_ends_normally_on_a_socket_exception_from_the_message_queue(): void
    {
        $this->mockQueue
            ->method('getMessage')
            ->willThrowException(new ConnectionException('Foo'));

        $this->mockQueue
            ->expects(self::never())
            ->method('sendMessage');

        $this->handlerWith(new StubMiddlewareHandler(OperationOutcomeResult::succeeded()))
            ->handle();
    }

    public function test_the_session_is_torn_down_after_a_request_closes_the_connection(): void
    {
        $this->mockQueue = $this->createMock(ServerQueue::class);
        $this->mockQueue
            ->method('isConnected')
            ->willReturn(false);
        $this->queueReturns([
            new LdapMessageRequest(
                1,
                new ModifyDnRequest(
                    'cn=foo,dc=bar',
                    'cn=bar',
                    true,
                ),
            ),
        ]);

        $this->handlerWith(
            new StubMiddlewareHandler(OperationOutcomeResult::succeeded()),
            teardown: $this->expectTeardown(),
        )->handle();
    }

    public function test_the_session_is_torn_down_when_the_client_closes_the_connection(): void
    {
        $this->queueReturns([]);

        $this->handlerWith(
            new StubMiddlewareHandler(OperationOutcomeResult::succeeded()),
            teardown: $this->expectTeardown(),
        )->handle();
    }

    public function test_the_session_is_torn_down_when_a_failure_ends_it(): void
    {
        $this->queueReturns([
            new LdapMessageRequest(
                1,
                new ModifyDnRequest(
                    'cn=foo,dc=bar',
                    'cn=bar',
                    true,
                ),
            ),
        ]);

        $this->handlerWith(
            new ThrowingMiddlewareHandler(new ProtocolException('The PDU is malformed.')),
            teardown: $this->expectTeardown(),
        )->handle();
    }

    public function test_the_session_is_torn_down_after_the_client_connection_is_closed(): void
    {
        $calls = [];
        $this->mockQueue
            ->method('close')
            ->willReturnCallback(static function () use (&$calls): void {
                $calls[] = 'close';
            });
        $teardown = $this->createMock(SessionTeardownInterface::class);
        $teardown
            ->method('tearDown')
            ->willReturnCallback(static function () use (&$calls): void {
                $calls[] = 'tearDown';
            });
        $this->queueReturns([]);

        $this->handlerWith(
            new StubMiddlewareHandler(OperationOutcomeResult::succeeded()),
            teardown: $teardown,
        )->handle();

        self::assertSame(
            [
                'close',
                'tearDown',
            ],
            $calls,
        );
    }

    public function test_an_abort_ends_what_the_session_waits_for_without_tearing_it_down(): void
    {
        $teardown = $this->createMock(SessionTeardownInterface::class);
        $teardown
            ->expects(self::once())
            ->method('abort');
        $teardown
            ->expects(self::never())
            ->method('tearDown');

        $this->handlerWith(
            new StubMiddlewareHandler(OperationOutcomeResult::succeeded()),
            teardown: $teardown,
        )->abort();
    }

    public function test_the_session_is_torn_down_when_closing_the_client_connection_fails(): void
    {
        $this->mockQueue
            ->method('close')
            ->willThrowException(new RuntimeException('The connection could not be closed.'));
        $this->queueReturns([]);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The connection could not be closed.');

        $this->handlerWith(
            new StubMiddlewareHandler(OperationOutcomeResult::succeeded()),
            teardown: $this->expectTeardown(),
        )->handle();
    }

    public function test_a_write_timeout_is_recorded_and_closes_without_a_notice_of_disconnect(): void
    {
        $recordingLogger = new RecordingLogger();
        $this->queueReturns([
            new LdapMessageRequest(1, new ModifyDnRequest('cn=foo,dc=bar', 'cn=bar', true)),
        ]);

        $this->mockQueue
            ->expects(self::never())
            ->method('sendMessage');
        $this->mockQueue
            ->expects(self::once())
            ->method('close');

        $closeReason = $this->handlerWith(
            new ThrowingMiddlewareHandler(new WriteTimeoutException('The write operation timed out after 600 seconds.')),
            new EventLogger($recordingLogger, EventLogPolicy::default()),
        )->handle();

        self::assertSame(
            ConnectionObservation::WriteTimeout,
            $closeReason,
        );
        $record = $this->findRecord(
            $recordingLogger,
            ServerEvent::ClientTimedOut,
        );
        self::assertSame(
            'The write operation timed out after 600 seconds.',
            $record['context']['reason_message'],
        );
    }

    public function test_an_idle_timeout_is_recorded_and_closes_without_a_notice_of_disconnect(): void
    {
        $recordingLogger = new RecordingLogger();
        $this->mockQueue
            ->method('getMessage')
            ->willThrowException(new IdleTimeoutException('The connection was idle for longer than the read timeout of 600 seconds.'));
        $this->mockQueue
            ->expects(self::never())
            ->method('sendMessage');
        $this->mockQueue
            ->expects(self::once())
            ->method('close');

        $closeReason = $this->handlerWith(
            new StubMiddlewareHandler(OperationOutcomeResult::succeeded()),
            new EventLogger($recordingLogger, EventLogPolicy::default()),
        )->handle();

        self::assertSame(
            ConnectionObservation::IdleTimeout,
            $closeReason,
        );
        $record = $this->findRecord(
            $recordingLogger,
            ServerEvent::ClientTimedOut,
        );
        self::assertSame(
            'The connection was idle for longer than the read timeout of 600 seconds.',
            $record['context'][EventContext::REASON_MESSAGE],
        );

        foreach ($recordingLogger->records as $logged) {
            self::assertNotSame(
                ServerEvent::NoticeOfDisconnectSent->value,
                $logged['context'][EventContext::EVENT] ?? null,
                'An idle client must not be sent a Notice of Disconnection.',
            );
        }
    }

    public function test_it_sends_a_notice_of_disconnect_and_closes_the_queue_on_shutdown(): void
    {
        $this->mockQueue
            ->expects(self::once())
            ->method('sendMessage')
            ->with(self::equalTo(new LdapMessageResponse(
                0,
                new ExtendedResponse(
                    new LdapResult(ResultCode::UNAVAILABLE, '', 'The server is shutting down.'),
                    ExtendedResponse::OID_NOTICE_OF_DISCONNECTION,
                ),
            )));
        $this->mockQueue
            ->expects(self::once())
            ->method('close');

        $this->handlerWith(new StubMiddlewareHandler(OperationOutcomeResult::succeeded()))
            ->shutdown();
    }

    public function test_it_sends_an_unavailable_notice_of_disconnect_and_closes_the_queue_when_it_can_no_longer_serve(): void
    {
        $this->mockQueue
            ->expects(self::once())
            ->method('sendMessage')
            ->with(self::equalTo(new LdapMessageResponse(
                0,
                new ExtendedResponse(
                    new LdapResult(
                        ResultCode::UNAVAILABLE,
                        '',
                        'The server is unavailable.',
                    ),
                    ExtendedResponse::OID_NOTICE_OF_DISCONNECTION,
                ),
            )));
        $this->mockQueue
            ->expects(self::once())
            ->method('close');

        $this->handlerWith(new StubMiddlewareHandler(OperationOutcomeResult::succeeded()))
            ->endAsUnavailable();
    }

    public function test_a_shutdown_while_a_request_is_processed_answers_it_before_the_notice(): void
    {
        $this->recordQueue();
        $this->queueReturns([
            $this->modifyDnMessage(1),
            $this->modifyDnMessage(2),
        ]);
        $handler = $this->answeringHandler(static fn(ServerProtocolHandler $handler) => $handler->shutdown());

        $handler->handle();

        self::assertSame(
            [1],
            $this->dispatched,
        );
        self::assertSame(
            [1, 'notice: The server is shutting down.', 'close'],
            $this->sent,
        );
    }

    public function test_a_shutdown_after_a_request_was_answered_is_sent_at_once_and_stops_the_next_request(): void
    {
        $this->recordQueue();
        $messages = [
            $this->modifyDnMessage(1),
            $this->modifyDnMessage(2),
        ];
        $handler = $this->answeringHandler(static function (): void {});
        $this->mockQueue
            ->method('getMessage')
            ->willReturnCallback(static function () use (&$messages, $handler): LdapMessageRequest {
                if (count($messages) === 1) {
                    $handler->shutdown();
                }

                return array_shift($messages) ?? throw new ConnectionException();
            });

        $handler->handle();

        self::assertSame(
            [1],
            $this->dispatched,
        );
        self::assertSame(
            [1, 'notice: The server is shutting down.', 'close'],
            $this->sent,
        );
    }

    #[DataProvider('runningRequestProvider')]
    public function test_a_session_can_switch_unless_a_request_that_may_wait_on_the_client_is_processed(
        RequestInterface $request,
        bool $switches,
    ): void {
        $this->queueReturns([
            new LdapMessageRequest(
                1,
                $request,
            ),
        ]);
        $answers = [];
        $handler = $this->answeringHandler(function (ServerProtocolHandler $handler) use (&$answers): void {
            $answers[] = $handler->switchTo($this->createStub(SessionResumerInterface::class));
        });

        $handler->handle();
        $answers[] = $handler->switchTo($this->createStub(SessionResumerInterface::class));

        self::assertSame(
            [$switches, true],
            $answers,
        );
    }

    /**
     * @return array<string, array{RequestInterface, bool}>
     */
    public static function runningRequestProvider(): array
    {
        return [
            'a write' => [
                new ModifyDnRequest(
                    'cn=a,dc=bar',
                    'cn=b',
                    true,
                ),
                true,
            ],
            'a search' => [
                Operations::search(Filters::present('objectClass')),
                false,
            ],
            'a SASL bind' => [
                new SaslBindRequest('SCRAM-SHA-256'),
                false,
            ],
        ];
    }

    public function test_a_notice_that_stalls_while_ending_the_session_ends_it_as_a_write_timeout(): void
    {
        $this->mockQueue
            ->method('getMessage')
            ->willThrowException(new MessageDecodeException(
                0,
                3,
                'The search request is malformed.',
            ));
        $this->mockQueue
            ->method('sendMessage')
            ->willThrowException(new WriteTimeoutException('The write operation timed out after 30 seconds.'));

        self::assertSame(
            ConnectionObservation::WriteTimeout,
            $this->handlerWith(new StubMiddlewareHandler(OperationOutcomeResult::succeeded()))->handle(),
        );
    }

    public function test_an_unexpected_throwable_emits_a_notice_of_disconnect_with_exception_context(): void
    {
        $recordingLogger = new RecordingLogger();
        $this->mockQueue
            ->method('getMessage')
            ->willThrowException(new RuntimeException('boom'));

        $this->handlerWith(
            new StubMiddlewareHandler(OperationOutcomeResult::succeeded()),
            new EventLogger($recordingLogger, EventLogPolicy::default()),
        )->handle();

        $record = $this->findRecord($recordingLogger, ServerEvent::NoticeOfDisconnectSent);
        self::assertSame(
            RuntimeException::class,
            $record['context']['exception_class'],
        );
        self::assertSame(
            'boom',
            $record['context']['exception_message'],
        );
        self::assertArrayNotHasKey(
            'exception_trace',
            $record['context'],
            'Trace must not appear with the default policy.',
        );
    }

    public function test_an_unexpected_throwable_includes_the_trace_when_policy_opts_in(): void
    {
        $recordingLogger = new RecordingLogger();
        $this->mockQueue
            ->method('getMessage')
            ->willThrowException(new RuntimeException('boom'));

        $this->handlerWith(
            new StubMiddlewareHandler(OperationOutcomeResult::succeeded()),
            new EventLogger($recordingLogger, EventLogPolicy::default()->withExceptionTraces()),
        )->handle();

        $record = $this->findRecord($recordingLogger, ServerEvent::NoticeOfDisconnectSent);
        self::assertNotEmpty($record['context']['exception_trace']);
    }

    public function test_a_write_timeout_is_logged_without_a_notice_of_disconnect(): void
    {
        $recordingLogger = new RecordingLogger();
        $this->queueReturns([
            new LdapMessageRequest(1, new ModifyDnRequest('cn=a,dc=bar', 'cn=b', true)),
        ]);

        $this->handlerWith(
            new ThrowingMiddlewareHandler(new WriteTimeoutException('The write operation timed out after 600 seconds.')),
            new EventLogger($recordingLogger, EventLogPolicy::default()),
        )->handle();

        $record = $this->findRecord(
            $recordingLogger,
            ServerEvent::ClientTimedOut,
        );
        self::assertSame(
            'The write operation timed out after 600 seconds.',
            $record['context'][EventContext::REASON_MESSAGE],
        );

        foreach ($recordingLogger->records as $logged) {
            self::assertNotSame(
                ServerEvent::NoticeOfDisconnectSent->value,
                $logged['context'][EventContext::EVENT] ?? null,
                'A stalled reader must not be sent a Notice of Disconnection.',
            );
        }
    }

    public function test_a_handled_request_is_released_before_the_next_one_is_read(): void
    {
        $handled = null;
        $isReleased = null;
        $this->mockQueue
            ->method('getMessage')
            ->willReturnCallback(static function () use (&$handled, &$isReleased): LdapMessageRequest {
                if ($handled === null) {
                    $message = new LdapMessageRequest(
                        1,
                        new ModifyDnRequest(
                            'cn=foo,dc=bar',
                            'cn=bar',
                            true,
                        ),
                    );
                    $handled = WeakReference::create($message);

                    return $message;
                }
                $isReleased = $handled->get() === null;

                throw new ConnectionException();
            });

        $this->handlerWith(new StubMiddlewareHandler(OperationOutcomeResult::succeeded()))
            ->handle();

        self::assertTrue($isReleased);
    }

    public function test_a_refused_request_is_released_before_the_next_one_is_read(): void
    {
        $refused = null;
        $isReleased = null;
        $this->mockQueue
            ->method('getMessage')
            ->willReturnCallback(static function () use (&$refused, &$isReleased): LdapMessageRequest {
                if ($refused === null) {
                    $failure = new MessageDecodeException(
                        2,
                        3,
                        'The search request is malformed.',
                    );
                    $refused = WeakReference::create($failure);

                    throw $failure;
                }
                $isReleased = $refused->get() === null;

                throw new ConnectionException();
            });

        $this->handlerWith(new StubMiddlewareHandler(OperationOutcomeResult::succeeded()))
            ->handle();

        self::assertTrue($isReleased);
    }

    public function test_a_failure_is_released_before_the_wait_for_the_client_to_close(): void
    {
        $failed = null;
        $isReleased = null;
        $this->mockQueue
            ->method('getMessage')
            ->willReturnCallback(static function () use (&$failed): never {
                $failure = new ProtocolException('The PDU is malformed.');
                $failed = WeakReference::create($failure);

                throw $failure;
            });
        $this->mockQueue
            ->method('discardInput')
            ->willReturnCallback(static function () use (&$failed, &$isReleased): void {
                $isReleased = $failed?->get() === null;
            });

        $this->handlerWith(new StubMiddlewareHandler(OperationOutcomeResult::succeeded()))
            ->handle();

        self::assertTrue($isReleased);
    }

    /**
     * Swaps in a queue that records, in order, the ID of each response sent, each notice and the close.
     */
    private function recordQueue(): void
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
                foreach ($responses as $response) {
                    $result = $response->getResponse();
                    $this->sent[] = $result instanceof ExtendedResponse
                        ? 'notice: ' . $result->getDiagnosticMessage()
                        : $response->getMessageId();
                }

                return $this->mockQueue;
            });
        $this->mockQueue
            ->method('close')
            ->willReturnCallback(function (): void {
                $this->sent[] = 'close';
            });
    }

    /**
     * A handler whose pipeline records each request, runs the given action mid-request, then answers it.
     *
     * @param Closure(ServerProtocolHandler): void $midRequest
     */
    private function answeringHandler(Closure $midRequest): ServerProtocolHandler
    {
        $handler = null;
        $handler = $this->handlerWith(new CallbackMiddlewareHandler(
            function (ServerRequestContext $context) use (&$handler, $midRequest): OperationResult {
                $id = $context->message->getMessageId();
                $this->dispatched[] = $id;
                /** @var ServerProtocolHandler $handler */
                $midRequest($handler);
                // A real queue refuses a response once it has closed.
                if ($this->mockQueue->isConnected()) {
                    $this->mockQueue->sendMessage(new LdapMessageResponse(
                        $id,
                        new ModifyDnResponse(ResultCode::SUCCESS),
                    ));
                }

                return OperationOutcomeResult::succeeded();
            },
        ));

        return $handler;
    }

    private function modifyDnMessage(int $id): LdapMessageRequest
    {
        return new LdapMessageRequest(
            $id,
            new ModifyDnRequest(
                'cn=' . $id . ',dc=bar',
                'cn=renamed' . $id,
                true,
            ),
        );
    }

    /**
     * @param list<LdapMessageRequest> $messages
     */
    private function queueReturns(array $messages): void
    {
        $this->mockQueue
            ->method('getMessage')
            ->willReturnCallback(static function () use (&$messages): LdapMessageRequest {
                if ($messages === []) {
                    throw new ConnectionException();
                }

                return array_shift($messages);
            });
    }

    private function expectTeardown(): SessionTeardownInterface
    {
        $teardown = $this->createMock(SessionTeardownInterface::class);
        $teardown
            ->expects(self::once())
            ->method('tearDown');

        return $teardown;
    }

    private function handlerWith(
        MiddlewareHandlerInterface $pipeline,
        ?EventLogger $eventLogger = null,
        SessionTeardownInterface $teardown = new NoSessionTeardown(),
    ): ServerProtocolHandler {
        $eventLogger ??= new EventLogger(null);

        return new ServerProtocolHandler(
            $this->mockQueue,
            new SwitchableDispatcher(
                new RequestDispatcher(
                    $this->mockQueue,
                    $pipeline,
                    new SessionIdentity(),
                    new OperationAuditor($eventLogger),
                    new ConnectionContext(),
                ),
                new OpenedSession(),
            ),
            new SessionCloser(
                $this->mockQueue,
                new SessionEndPolicy(
                    new DisconnectSender(
                        $this->mockQueue,
                        $eventLogger,
                    ),
                    $eventLogger,
                ),
                new SessionEnding(),
            ),
            new DecodeFailureResponder(
                $this->mockQueue,
                new SessionIdentity(),
                $eventLogger,
            ),
            teardown: $teardown,
        );
    }

    private function expectNoticeOfDisconnect(string $message): void
    {
        $this->mockQueue
            ->expects(self::once())
            ->method('sendMessage')
            ->with(self::equalTo(new LdapMessageResponse(
                0,
                new ExtendedResponse(
                    new LdapResult(ResultCode::PROTOCOL_ERROR, '', $message),
                    ExtendedResponse::OID_NOTICE_OF_DISCONNECTION,
                ),
            )));
    }

    /**
     * @return array{level: string, message: string, context: array<string, mixed>}
     */
    private function findRecord(
        RecordingLogger $logger,
        ServerEvent $event,
    ): array {
        foreach ($logger->records as $record) {
            if (($record['context'][EventContext::EVENT] ?? null) === $event->value) {
                return $record;
            }
        }

        self::fail(sprintf('No record found for event "%s".', $event->value));
    }
}
