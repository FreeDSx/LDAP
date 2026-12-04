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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\Queue\Response;

use Closure;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Exception\MessageDecodeException;
use FreeDSx\Ldap\Exception\RequestValidationException;
use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Request\AbandonRequest;
use FreeDSx\Ldap\Operation\Request\CancelRequest;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Request\SaslBindRequest;
use FreeDSx\Ldap\Operation\Request\UnbindRequest;
use FreeDSx\Ldap\Operation\Response\BindResponse;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\Response\ModifyResponse;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\Response\OutOfSequenceResponder;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\OperationAuditor;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class OutOfSequenceResponderTest extends TestCase
{
    private ServerQueue&MockObject $queue;

    private RecordingLogger $logger;

    private OutOfSequenceResponder $subject;

    private ServerAuthorization $authorization;

    /**
     * @var list<LdapMessageRequest|MessageDecodeException>
     */
    private array $waiting = [];

    /**
     * @var list<LdapMessageResponse>
     */
    private array $sent = [];

    /**
     * @var list<LdapMessageRequest>
     */
    private array $buffered = [];

    /**
     * @var list<LdapMessageRequest>
     */
    private array $unheld = [];

    private bool $isReadAheadPaused = false;

    protected function setUp(): void
    {
        $this->queue = $this->createMock(ServerQueue::class);
        $this->queue
            ->method('pollMessage')
            ->willReturnCallback($this->nextWaiting(...));
        $this->queue
            ->method('readWaitingRequest')
            ->willReturnCallback($this->nextWaiting(...));
        $this->queue
            ->method('bufferReadAhead')
            ->willReturnCallback(function (LdapMessageRequest $message): void {
                $this->buffered[] = $message;
            });
        $this->queue
            ->method('bufferedRequests')
            ->willReturnCallback(fn(): array => $this->buffered);
        $this->queue
            ->method('removeBuffered')
            ->willReturnCallback(function (LdapMessageRequest $message): void {
                $this->buffered = array_values(array_filter(
                    $this->buffered,
                    static fn(LdapMessageRequest $buffered): bool => $buffered !== $message,
                ));
            });
        $this->queue
            ->method('isHeld')
            ->willReturnCallback(fn(LdapMessageRequest $message): bool => !in_array(
                $message,
                $this->unheld,
                true,
            ));
        $this->queue
            ->method('isReadAheadPaused')
            ->willReturnCallback(fn(): bool => $this->isReadAheadPaused);
        $this->queue
            ->method('sendMessage')
            ->willReturnCallback(function (LdapMessageResponse ...$responses): ServerQueue {
                array_push(
                    $this->sent,
                    ...$responses,
                );

                return $this->queue;
            });
        $this->logger = new RecordingLogger();
        $eventLogger = new EventLogger(
            $this->logger,
            EventLogPolicy::all(),
        );
        $this->authorization = new ServerAuthorization(TestServerOptions::defaults());

        $this->subject = new OutOfSequenceResponder(
            $this->queue,
            $this->authorization,
            $eventLogger,
            new OperationAuditor($eventLogger),
        );
    }

    #[DataProvider('signalProvider')]
    public function test_a_cancel_or_abandon_naming_the_stream_is_its_signal_and_is_not_answered(RequestInterface $request): void
    {
        $signal = new LdapMessageRequest(
            3,
            $request,
        );
        $this->waiting = [$signal];

        self::assertSame(
            $signal,
            $this->subject->signalOrRefuse(2),
        );
        self::assertSame(
            [],
            $this->sent,
        );
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function signalProvider(): iterable
    {
        yield 'a cancel' => [new CancelRequest(2)];
        yield 'an abandon' => [new AbandonRequest(2)];
    }

    public function test_an_unbind_is_the_signal_and_is_left_for_the_dispatcher(): void
    {
        $unbind = new LdapMessageRequest(
            3,
            new UnbindRequest(),
        );
        $this->waiting = [$unbind];

        $this->queue
            ->expects(self::once())
            ->method('requeue')
            ->with($unbind);

        self::assertSame(
            $unbind,
            $this->subject->signalOrRefuse(2),
        );
        self::assertSame(
            [],
            $this->sent,
        );
    }

    public function test_an_abandon_naming_another_operation_is_dropped_without_a_response(): void
    {
        $this->waiting = [
            new LdapMessageRequest(
                3,
                new AbandonRequest(1),
            ),
        ];

        self::assertNull($this->subject->signalOrRefuse(2));
        self::assertSame(
            [],
            $this->sent,
        );
    }

    #[DataProvider('refusedRequestProvider')]
    public function test_a_request_is_refused_with_an_operations_error_on_its_own_message_id(
        RequestInterface $request,
        string $responseClass,
    ): void {
        $this->waiting = [
            new LdapMessageRequest(
                3,
                $request,
            ),
        ];

        self::assertNull($this->subject->signalOrRefuse(2));
        self::assertCount(
            1,
            $this->sent,
        );
        self::assertSame(
            3,
            $this->sent[0]->getMessageId(),
        );

        $response = $this->sent[0]->getResponse();

        self::assertSame(
            $responseClass,
            $response::class,
        );
        self::assertInstanceOf(
            LdapResult::class,
            $response,
        );
        self::assertSame(
            ResultCode::OPERATIONS_ERROR,
            $response->getResultCode(),
        );
    }

    /**
     * @return iterable<string, array{RequestInterface, class-string}>
     */
    public static function refusedRequestProvider(): iterable
    {
        yield 'a simple bind' => [
            Operations::bind(
                'cn=user,dc=foo,dc=bar',
                '12345',
            ),
            BindResponse::class,
        ];
        yield 'a SASL bind' => [
            new SaslBindRequest('PLAIN'),
            BindResponse::class,
        ];
        yield 'a StartTLS' => [
            new ExtendedRequest(ExtendedRequest::OID_START_TLS),
            ExtendedResponse::class,
        ];
        yield 'a WhoAmI' => [
            Operations::whoami(),
            ExtendedResponse::class,
        ];
        yield 'a cancel naming another operation' => [
            new CancelRequest(1),
            ExtendedResponse::class,
        ];
        yield 'a search' => [
            Operations::read('dc=foo,dc=bar'),
            SearchResultDone::class,
        ];
        yield 'a modify' => [
            Operations::modify(
                'dc=foo,dc=bar',
                Change::replace(
                    'description',
                    'foo',
                ),
            ),
            ModifyResponse::class,
        ];
    }

    public function test_every_waiting_request_is_refused_in_one_poll(): void
    {
        $this->waiting = [
            new LdapMessageRequest(
                3,
                Operations::whoami(),
            ),
            new LdapMessageRequest(
                4,
                Operations::whoami(),
            ),
        ];

        self::assertNull($this->subject->signalOrRefuse(2));
        self::assertSame(
            [3, 4],
            array_map(
                static fn(LdapMessageResponse $response): int => $response->getMessageId(),
                $this->sent,
            ),
        );
    }

    public function test_reading_stops_at_a_signal_behind_a_refused_request(): void
    {
        $cancel = new LdapMessageRequest(
            4,
            new CancelRequest(2),
        );
        $later = new LdapMessageRequest(
            5,
            Operations::whoami(),
        );
        $this->waiting = [
            new LdapMessageRequest(
                3,
                Operations::whoami(),
            ),
            $cancel,
            $later,
        ];

        self::assertSame(
            $cancel,
            $this->subject->signalOrRefuse(2),
        );
        self::assertCount(
            1,
            $this->sent,
        );
        self::assertSame(
            [$later],
            $this->waiting,
        );
    }

    #[DataProvider('reusedMessageIdProvider')]
    public function test_a_request_reusing_the_message_id_of_the_stream_ends_the_session(RequestInterface $request): void
    {
        $this->waiting = [
            new LdapMessageRequest(
                2,
                $request,
            ),
        ];

        $this->expectException(RequestValidationException::class);

        $this->subject->signalOrRefuse(2);
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function reusedMessageIdProvider(): iterable
    {
        yield 'a WhoAmI' => [Operations::whoami()];
        yield 'a cancel naming the stream' => [new CancelRequest(2)];
    }

    public function test_a_refusal_is_recorded_as_a_refused_operation(): void
    {
        $this->waiting = [
            new LdapMessageRequest(
                3,
                Operations::whoami(),
            ),
        ];

        $this->subject->signalOrRefuse(2);

        self::assertSame(
            ServerEvent::OperationRefused->value,
            $this->logger->records[0]['context'][EventContext::EVENT] ?? null,
        );
        self::assertSame(
            ResultCode::OPERATIONS_ERROR,
            $this->logger->records[0]['context'][EventContext::RESULT_CODE] ?? null,
        );
    }

    public function test_a_cancel_behind_waiting_requests_is_found_in_one_poll_with_those_requests_buffered_in_order(): void
    {
        $this->waiting = [
            $this->delete(5),
            $this->delete(6),
            new LdapMessageRequest(
                7,
                new CancelRequest(2),
            ),
        ];

        $signal = $this->subject->signalOrBuffer(2);

        self::assertSame(
            [
                7,
                [
                    5,
                    6,
                ],
            ],
            [
                $signal?->getMessageId(),
                $this->bufferedMessageIds(),
            ],
        );
    }

    public function test_an_unbind_behind_a_stream_that_ends_on_its_own_is_buffered_and_signals_it(): void
    {
        $this->waiting = [
            new LdapMessageRequest(
                3,
                new UnbindRequest(),
            ),
            $this->delete(4),
        ];

        $signal = $this->subject->signalOrBuffer(2);

        self::assertSame(
            [
                3,
                [3],
                1,
            ],
            [
                $signal?->getMessageId(),
                $this->bufferedMessageIds(),
                count($this->waiting),
            ],
        );
    }

    public function test_a_request_past_what_read_ahead_holds_is_refused_as_busy_and_a_cancel_behind_it_still_signals(): void
    {
        $this->isReadAheadPaused = true;
        $this->waiting = [
            $this->delete(5),
            new LdapMessageRequest(
                6,
                new CancelRequest(2),
            ),
        ];

        $signal = $this->subject->signalOrBuffer(2);

        self::assertSame(
            [
                6,
                [5 => ResultCode::BUSY],
                [ResultCode::BUSY],
                [],
            ],
            [
                $signal?->getMessageId(),
                $this->sentResultCodes(),
                $this->logger->valuesOf(
                    ServerEvent::OperationRefused,
                    EventContext::RESULT_CODE,
                ),
                $this->bufferedMessageIds(),
            ],
        );
    }

    public function test_an_unbind_past_what_read_ahead_holds_is_buffered_and_signals_the_stream(): void
    {
        $this->isReadAheadPaused = true;
        $this->waiting = [
            new LdapMessageRequest(
                3,
                new UnbindRequest(),
            ),
        ];

        $signal = $this->subject->signalOrBuffer(2);

        self::assertSame(
            [
                3,
                [3],
                [],
            ],
            [
                $signal?->getMessageId(),
                $this->bufferedMessageIds(),
                $this->sentResultCodes(),
            ],
        );
    }

    #[DataProvider('unbufferedAbandonProvider')]
    public function test_an_abandon_of_another_operation_read_ahead_cannot_hold_is_dropped_and_recorded(
        bool $isReadAheadPaused,
        bool $isHeld,
    ): void {
        $abandon = new LdapMessageRequest(
            5,
            new AbandonRequest(99),
        );
        $this->isReadAheadPaused = $isReadAheadPaused;
        $this->unheld = $isHeld ? [] : [$abandon];
        $this->waiting = [$abandon];

        $signal = $this->subject->signalOrBuffer(2);

        self::assertSame(
            [
                null,
                [],
                [],
                [ResultCode::BUSY],
            ],
            [
                $signal,
                $this->bufferedMessageIds(),
                $this->sentResultCodes(),
                $this->logger->valuesOf(
                    ServerEvent::OperationRefused,
                    EventContext::RESULT_CODE,
                ),
            ],
        );
    }

    /**
     * @return iterable<string, array{bool, bool}>
     */
    public static function unbufferedAbandonProvider(): iterable
    {
        yield 'past what read-ahead holds' => [
            true,
            true,
        ];
        yield 'without room to hold it' => [
            false,
            false,
        ];
    }

    #[DataProvider('reusedMessageIdBehindAStreamThatEndsOnItsOwnProvider')]
    public function test_a_request_behind_a_stream_that_ends_on_its_own_reusing_its_message_id_ends_the_session(
        LdapMessageRequest|MessageDecodeException $reusing,
        bool $isReadAheadPaused,
    ): void {
        $this->isReadAheadPaused = $isReadAheadPaused;
        $this->waiting = [$reusing];

        $this->expectException(RequestValidationException::class);

        $this->subject->signalOrBuffer(2);
    }

    /**
     * @return iterable<string, array{LdapMessageRequest|MessageDecodeException, bool}>
     */
    public static function reusedMessageIdBehindAStreamThatEndsOnItsOwnProvider(): iterable
    {
        yield 'a cancel naming it' => [
            new LdapMessageRequest(
                2,
                new CancelRequest(2),
            ),
            false,
        ];
        yield 'a request read-ahead holds' => [
            new LdapMessageRequest(
                2,
                Operations::whoami(),
            ),
            false,
        ];
        yield 'a request past what read-ahead holds' => [
            new LdapMessageRequest(
                2,
                Operations::whoami(),
            ),
            true,
        ];
        yield 'an undecodable request past what read-ahead holds' => [
            self::undecodable(
                2,
                0,
            ),
            true,
        ];
    }

    public function test_a_request_read_ahead_without_room_to_hold_it_is_refused_as_busy_instead_of_buffered(): void
    {
        $unheld = $this->delete(5);
        $this->unheld = [$unheld];
        $this->waiting = [
            $this->delete(4),
            $unheld,
        ];

        $this->subject->signalOrBuffer(2);

        self::assertSame(
            [
                [4],
                [5 => ResultCode::BUSY],
            ],
            [
                $this->bufferedMessageIds(),
                $this->sentResultCodes(),
            ],
        );
    }

    #[DataProvider('unheldSignalProvider')]
    public function test_a_signal_read_without_room_to_hold_it_still_signals_the_stream(RequestInterface $request): void
    {
        $signal = new LdapMessageRequest(
            3,
            $request,
        );
        $this->unheld = [$signal];
        $this->waiting = [$signal];

        self::assertSame(
            [
                $signal,
                [],
            ],
            [
                $this->subject->signalOrBuffer(2),
                $this->sentResultCodes(),
            ],
        );
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function unheldSignalProvider(): iterable
    {
        yield 'a cancel' => [new CancelRequest(2)];
        yield 'an abandon' => [new AbandonRequest(2)];
        yield 'an unbind' => [new UnbindRequest()];
    }

    public function test_an_undecodable_request_past_what_read_ahead_holds_is_refused_as_busy_and_recorded(): void
    {
        $this->isReadAheadPaused = true;
        $this->waiting = [
            self::undecodable(
                5,
                0,
            ),
        ];

        $this->subject->signalOrBuffer(2);

        self::assertSame(
            [
                [5 => ResultCode::BUSY],
                [BindResponse::class],
                [5],
            ],
            [
                $this->sentResultCodes(),
                array_map(
                    static fn(LdapMessageResponse $response): string => $response->getResponse()::class,
                    $this->sent,
                ),
                $this->logger->valuesOf(
                    ServerEvent::OperationRefused,
                    EventContext::MESSAGE_ID,
                ),
            ],
        );
    }

    #[DataProvider('undecodableLeftToTheDecodeFailureHandlingProvider')]
    public function test_an_undecodable_request_is_left_to_the_decode_failure_handling_when_not_refused_as_busy(
        MessageDecodeException $undecodable,
        bool $isReadAheadPaused,
    ): void {
        $this->isReadAheadPaused = $isReadAheadPaused;
        $this->waiting = [$undecodable];

        try {
            $this->subject->signalOrBuffer(2);
            self::fail('The undecodable request was refused as busy.');
        } catch (MessageDecodeException $e) {
            self::assertSame(
                [
                    $undecodable,
                    [],
                ],
                [
                    $e,
                    $this->sent,
                ],
            );
        }
    }

    /**
     * @return iterable<string, array{MessageDecodeException, bool}>
     */
    public static function undecodableLeftToTheDecodeFailureHandlingProvider(): iterable
    {
        yield 'within what read-ahead holds' => [
            self::undecodable(
                5,
                0,
            ),
            false,
        ];
        yield 'on the reserved message ID' => [
            self::undecodable(
                0,
                0,
            ),
            true,
        ];
        yield 'with no response to refuse it with' => [
            self::undecodable(
                5,
                2,
            ),
            true,
        ];
    }

    #[DataProvider('signalProvider')]
    public function test_a_cancel_or_abandon_read_ahead_before_the_stream_began_is_taken_from_the_buffer_as_its_signal(
        RequestInterface $request,
    ): void {
        $signal = new LdapMessageRequest(
            6,
            $request,
        );
        $this->buffered = [
            $this->delete(5),
            $signal,
        ];

        self::assertSame(
            [
                $signal,
                [5],
            ],
            [
                $this->subject->signalOrBuffer(2),
                $this->bufferedMessageIds(),
            ],
        );
    }

    public function test_a_cancel_read_ahead_before_the_stream_began_reusing_its_message_id_ends_the_session(): void
    {
        $this->buffered = [
            new LdapMessageRequest(
                2,
                new CancelRequest(2),
            ),
        ];

        $this->expectException(RequestValidationException::class);

        $this->subject->signalOrBuffer(2);
    }

    public function test_an_unbind_read_ahead_before_the_stream_began_signals_it_and_stays_buffered(): void
    {
        $unbind = new LdapMessageRequest(
            6,
            new UnbindRequest(),
        );
        $this->buffered = [
            $this->delete(5),
            $unbind,
        ];

        self::assertSame(
            [
                $unbind,
                [
                    5,
                    6,
                ],
            ],
            [
                $this->subject->signalOrBuffer(2),
                $this->bufferedMessageIds(),
            ],
        );
    }

    public function test_a_cancel_refused_for_a_critical_control_is_recorded_with_the_identity_of_the_session(): void
    {
        $this->authorization->setToken(BindToken::fromDn('cn=user,dc=foo,dc=bar'));
        $this->waiting = [
            new LdapMessageRequest(
                3,
                new CancelRequest(2),
                Controls::subtreeDelete(),
            ),
        ];

        $this->subject->signalOrBuffer(2);

        self::assertSame(
            ['cn=user,dc=foo,dc=bar'],
            array_map(
                static fn(mixed $subject): mixed => is_array($subject) ? $subject[EventContext::DN] ?? null : null,
                $this->logger->valuesOf(
                    ServerEvent::CriticalControlRejected,
                    EventContext::SUBJECT,
                ),
            ),
        );
    }

    public function test_one_poll_behind_a_stream_that_ends_on_its_own_reads_at_most_128_requests(): void
    {
        $this->waiting = array_map(
            $this->delete(...),
            range(
                3,
                202,
            ),
        );

        $this->subject->signalOrBuffer(2);

        self::assertCount(
            128,
            $this->buffered,
        );
    }

    /**
     * @return iterable<string, array{Closure(OutOfSequenceResponder): ?LdapMessageRequest}>
     */
    public static function streamProvider(): iterable
    {
        yield 'a persistent stream' => [static fn(OutOfSequenceResponder $responder): ?LdapMessageRequest => $responder->signalOrRefuse(2)];
        yield 'a stream that ends on its own' => [static fn(OutOfSequenceResponder $responder): ?LdapMessageRequest => $responder->signalOrBuffer(2)];
    }

    /**
     * @param Closure(OutOfSequenceResponder): ?LdapMessageRequest $poll
     */
    #[DataProvider('streamProvider')]
    public function test_a_cancel_naming_the_stream_with_a_critical_control_it_cannot_take_is_answered_as_unavailable_instead(Closure $poll): void
    {
        $this->waiting = [
            new LdapMessageRequest(
                3,
                new CancelRequest(2),
                Controls::subtreeDelete(),
            ),
        ];

        $signal = $poll($this->subject);

        self::assertSame(
            [
                null,
                [3 => ResultCode::UNAVAILABLE_CRITICAL_EXTENSION],
                [ResultCode::UNAVAILABLE_CRITICAL_EXTENSION],
            ],
            [
                $signal,
                $this->sentResultCodes(),
                $this->logger->valuesOf(
                    ServerEvent::CriticalControlRejected,
                    EventContext::RESULT_CODE,
                ),
            ],
        );
    }

    /**
     * @param Closure(OutOfSequenceResponder): ?LdapMessageRequest $poll
     */
    #[DataProvider('streamProvider')]
    public function test_an_abandon_naming_the_stream_with_a_critical_control_still_signals_it(Closure $poll): void
    {
        $abandon = new LdapMessageRequest(
            3,
            new AbandonRequest(2),
            Controls::subtreeDelete(),
        );
        $this->waiting = [$abandon];

        self::assertSame(
            $abandon,
            $poll($this->subject),
        );
    }

    private function nextWaiting(): ?LdapMessageRequest
    {
        $next = array_shift($this->waiting);
        if ($next instanceof MessageDecodeException) {
            throw $next;
        }

        return $next;
    }

    private static function undecodable(
        int $messageId,
        int $protocolOpTag,
    ): MessageDecodeException {
        return new MessageDecodeException(
            $messageId,
            $protocolOpTag,
            'The request could not be decoded.',
        );
    }

    private function delete(int $messageId): LdapMessageRequest
    {
        return new LdapMessageRequest(
            $messageId,
            Operations::delete('cn=foo,dc=bar'),
        );
    }

    /**
     * @return array<int, int>
     */
    private function sentResultCodes(): array
    {
        $resultCodes = [];

        foreach ($this->sent as $response) {
            $result = $response->getResponse();

            if ($result instanceof LdapResult) {
                $resultCodes[$response->getMessageId()] = $result->getResultCode();
            }
        }

        return $resultCodes;
    }

    /**
     * @return list<int>
     */
    private function bufferedMessageIds(): array
    {
        return array_map(
            static fn(LdapMessageRequest $message): int => $message->getMessageId(),
            $this->buffered,
        );
    }
}
