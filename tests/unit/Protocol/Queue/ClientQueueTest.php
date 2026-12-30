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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\Queue;

use FreeDSx\Asn1\Asn1;
use FreeDSx\Asn1\Encoder\EncoderInterface;
use FreeDSx\Asn1\Type\IncompleteType;
use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\MessageDecodeException;
use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\Exception\UnsolicitedNotificationException;
use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Response\DeleteResponse;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\Decoder\ResponseMessageDecoder;
use FreeDSx\Ldap\Protocol\LdapEncoder;
use FreeDSx\Ldap\Protocol\LdapMessage;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\ClientQueue;
use FreeDSx\Socket\Exception\ConnectionException;
use FreeDSx\Socket\Exception\WaitCancelledException;
use FreeDSx\Socket\Exception\WriteTimeoutException;
use FreeDSx\Socket\Socket;
use FreeDSx\Socket\SocketPool;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Throwable;

final class ClientQueueTest extends TestCase
{
    private ClientQueue $subject;

    private SocketPool&MockObject $mockPool;

    private Socket&MockObject $mockSocket;

    private EncoderInterface&MockObject $mockEncoder;

    private ResponseMessageDecoder $messageDecoder;

    protected function setUp(): void
    {
        $this->mockPool = $this->createMock(SocketPool::class);
        $this->mockSocket = $this->createMock(Socket::class);
        $this->mockEncoder = $this->createMock(EncoderInterface::class);
        $this->messageDecoder = Container::forClient(new ClientOptions())->get(ResponseMessageDecoder::class);

        $this->mockEncoder
            ->method('getLastPosition')
            ->willReturn(3);

        $this->mockPool
            ->method('connect')
            ->willReturn($this->mockSocket);

        $this->mockSocket
            ->method('read')
            ->willReturnOnConsecutiveCalls(
                'foo',
                false,
            );

        $this->subject = new ClientQueue(
            $this->mockPool,
            $this->messageDecoder,
            $this->mockEncoder,
        );
    }

    public function test_it_should_send_a_message(): void
    {
        $this->mockEncoder
            ->expects($this->once())
            ->method('encode')
            ->willReturn('foo');

        $this->mockSocket
            ->expects($this->once())
            ->method('write')
            ->with('foo');

        $this->subject->sendMessage(new LdapMessageRequest(
            1,
            Operations::whoami(),
        ));
    }

    public function test_it_should_get_a_response_message(): void
    {
        $this->mockEncoder
            ->expects($this->once())
            ->method('decode')
            ->willReturn(
                Asn1::sequence(
                    Asn1::integer(3),
                    Asn1::application(11, Asn1::sequence(
                        Asn1::enumerated(0),
                        Asn1::octetString('dc=foo,dc=bar'),
                        Asn1::octetString(''),
                    )),
                    Asn1::context(0, (new IncompleteType((new LdapEncoder())->encode((new Control('foo'))->toAsn1())))->setIsConstructed(true)),
                ),
            );

        $this->subject->getMessage();
    }

    public function test_it_should_throw_an_unsolicited_notification_exception_when_one_is_received(): void
    {
        $this->mockEncoder
            ->method('decode')
            ->willReturn(
                Asn1::sequence(
                    Asn1::integer(0),
                    Asn1::application(24, Asn1::sequence(
                        Asn1::enumerated(0),
                        Asn1::octetString('dc=foo,dc=bar'),
                        Asn1::octetString('foo'),
                        Asn1::context(10, Asn1::octetString(ExtendedResponse::OID_NOTICE_OF_DISCONNECTION)),
                    )),
                ),
            );

        self::expectException(UnsolicitedNotificationException::class);

        $this->subject->getMessage();
    }

    public function test_it_should_throw_a_protocol_exception_if_the_message_id_was_unexpected(): void
    {
        $this->mockEncoder
            ->method('decode')
            ->willReturn(
                Asn1::sequence(
                    Asn1::integer(3),
                    Asn1::application(11, Asn1::sequence(
                        Asn1::enumerated(0),
                        Asn1::octetString('dc=foo,dc=bar'),
                        Asn1::octetString(''),
                    )),
                    Asn1::context(0, (new IncompleteType((new LdapEncoder())->encode((new Control('foo'))->toAsn1())))->setIsConstructed(true)),
                ),
            );

        self::expectException(ProtocolException::class);

        $this->subject->getMessage(2);
    }

    public function test_it_should_skip_late_answers_to_the_requests_before_the_one_in_progress(): void
    {
        $queue = $this->queueReceiving(
            self::encodeAnswer(1) . self::encodeAnswer(2),
            self::encodeAnswer(3),
        );
        $queue->skipAnswersBefore(3);

        self::assertSame(
            3,
            $queue->getMessage(3)->getMessageId(),
        );
    }

    /**
     * @return array<string, array{int}>
     */
    public static function unexpectedMessageIdProvider(): array
    {
        return [
            'no request' => [0],
            'a request still in progress' => [2],
            'a request never sent' => [4],
        ];
    }

    #[DataProvider('unexpectedMessageIdProvider')]
    public function test_it_should_not_skip_an_answer_that_is_not_late(int $messageId): void
    {
        $queue = $this->queueReceiving(
            self::encodeAnswer($messageId),
            self::encodeAnswer(3),
        );
        $queue->skipAnswersBefore(2);

        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage("Expected message ID 3, but received {$messageId}");

        $queue->getMessage(3);
    }

    public function test_an_answer_taken_from_a_request_in_progress_closes_the_connection(): void
    {
        $queue = $this->queueReceiving(
            self::encodeAnswer(2),
            self::encodeAnswer(2),
        );
        $queue->skipAnswersBefore(2);

        try {
            $queue->getMessage(3);
        } catch (ProtocolException) {
        }

        $this->expectException(ConnectionException::class);
        $this->expectExceptionMessage('The connection was closed while waiting for a response.');

        $queue->getMessage(2);
    }

    public function test_a_request_of_a_closed_connection_is_not_answered_from_the_next_one(): void
    {
        $queue = $this->queueReceiving(self::encodeAnswer(1));
        $closedId = $queue->generateId();
        $queue->close();
        $queue->sendMessage(new LdapMessageRequest(
            $queue->generateId(),
            Operations::whoami(),
        ));

        $this->expectException(ConnectionException::class);
        $this->expectExceptionMessage('The connection was closed while waiting for a response.');

        $queue->getMessage($closedId);
    }

    public function test_a_message_id_is_not_used_again_on_the_next_connection(): void
    {
        $queue = $this->queueReceiving();
        $closedId = $queue->generateId();
        $queue->close();

        self::assertGreaterThan(
            $closedId,
            $queue->generateId(),
        );
    }

    public function test_a_lost_connection_that_was_never_upgraded_is_reopened_on_the_next_request(): void
    {
        $connects = 0;
        $queue = $this->queueCountingConnects($connects);

        $queue->closeAfterFailure();
        $queue->sendMessage(new LdapMessageRequest(
            1,
            Operations::whoami(),
        ));

        self::assertSame(
            2,
            $connects,
        );
    }

    public function test_a_read_after_the_connection_is_closed_fails_instead_of_reconnecting(): void
    {
        $connects = 0;
        $queue = $this->queueCountingConnects($connects);
        $queue->close();

        $this->expectException(ConnectionException::class);

        try {
            $queue->getMessage();
        } finally {
            self::assertSame(
                1,
                $connects,
            );
        }
    }

    public function test_a_request_after_the_connection_is_closed_for_good_fails_instead_of_reconnecting(): void
    {
        $connects = 0;
        $queue = $this->queueCountingConnects($connects);
        $queue->closeForGood();

        $this->expectException(ConnectionException::class);

        try {
            $queue->sendMessage(new LdapMessageRequest(
                1,
                Operations::whoami(),
            ));
        } finally {
            self::assertSame(
                1,
                $connects,
            );
        }
    }

    public function test_a_failed_send_reports_the_notice_of_disconnection_the_server_sent_before_it(): void
    {
        $queue = $this->queueFailingToSend(
            new ConnectionException('Broken pipe'),
            self::encodeAnswer(1) . self::encodeNotification(ExtendedResponse::OID_NOTICE_OF_DISCONNECTION),
        );

        $this->expectExceptionObject(new UnsolicitedNotificationException(
            'The request is too large.',
            ResultCode::PROTOCOL_ERROR,
        ));

        $queue->sendMessage(new LdapMessageRequest(
            2,
            Operations::whoami(),
        ));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function pendingWithoutANoticeProvider(): array
    {
        return [
            'nothing' => [''],
            'a late answer' => [self::encodeAnswer(1)],
            'another notification' => [self::encodeNotification('1.3.6.1.1.21.4')],
            'the start of a notice' => [
                substr(
                    self::encodeNotification(ExtendedResponse::OID_NOTICE_OF_DISCONNECTION),
                    0,
                    10,
                ),
            ],
            'no LDAP message' => ["\x02\x01\x05"],
        ];
    }

    #[DataProvider('pendingWithoutANoticeProvider')]
    public function test_a_failed_send_reports_its_own_failure_without_a_notice_of_disconnection(string $pending): void
    {
        $failure = new ConnectionException('Broken pipe');
        $queue = $this->queueFailingToSend(
            $failure,
            $pending,
        );
        $caught = null;

        try {
            $queue->sendMessage(new LdapMessageRequest(
                2,
                Operations::whoami(),
            ));
        } catch (Throwable $e) {
            $caught = $e;
        }

        self::assertSame(
            $failure,
            $caught,
        );
    }

    /**
     * @param class-string<ConnectionException> $failure
     */
    #[TestWith([WriteTimeoutException::class])]
    #[TestWith([WaitCancelledException::class])]
    public function test_a_send_that_no_longer_waits_does_not_look_for_a_notice_of_disconnection(string $failure): void
    {
        $queue = $this->queueFailingToSend(
            new $failure('The data was not taken.'),
            self::encodeNotification(ExtendedResponse::OID_NOTICE_OF_DISCONNECTION),
        );

        $this->expectException($failure);

        $queue->sendMessage(new LdapMessageRequest(
            2,
            Operations::whoami(),
        ));
    }

    public function test_it_should_decode_a_search_result_entry_identically_to_the_type_graph(): void
    {
        $bytes = $this->encodeSearchResultEntry(7);

        self::assertEquals(
            $this->decodedThroughTheTypeGraph($bytes),
            $this->queueReceiving($bytes)->getMessage(),
        );
    }

    public function test_it_should_decode_a_search_result_entry_with_controls_identically_to_the_type_graph(): void
    {
        $bytes = $this->encodeSearchResultEntry(
            7,
            new Control('1.2.3'),
        );

        self::assertEquals(
            $this->decodedThroughTheTypeGraph($bytes),
            $this->queueReceiving($bytes)->getMessage(),
        );
    }

    public function test_it_should_decode_a_search_result_entry_received_across_reads(): void
    {
        $bytes = $this->encodeSearchResultEntry(7);
        $half = intdiv(
            strlen($bytes),
            2,
        );

        self::assertEquals(
            $this->decodedThroughTheTypeGraph($bytes),
            $this->queueReceiving(
                substr(
                    $bytes,
                    0,
                    $half,
                ),
                substr(
                    $bytes,
                    $half,
                ),
            )->getMessage(),
        );
    }

    public function test_it_should_decode_consecutive_search_result_entries_from_a_single_read(): void
    {
        $first = $this->encodeSearchResultEntry(1);
        $second = $this->encodeSearchResultEntry(2);
        $queue = $this->queueReceiving($first . $second);

        self::assertSame(
            1,
            $queue->getMessage()->getMessageId(),
        );
        self::assertSame(
            2,
            $queue->getMessage()->getMessageId(),
        );
    }

    public function test_it_should_decode_a_search_result_entry_only_the_type_graph_tolerates(): void
    {
        $bytes = (new LdapEncoder())->encode(Asn1::sequence(
            Asn1::integer(3),
            Asn1::application(SearchResultEntry::TAG_NUMBER, Asn1::sequence(
                Asn1::octetString('cn=foo,dc=bar'),
                Asn1::sequenceOf(Asn1::sequence(
                    Asn1::octetString('cn'),
                    Asn1::sequence(Asn1::octetString('foo')),
                )),
            )),
        ));

        self::assertEquals(
            $this->decodedThroughTheTypeGraph($bytes),
            $this->queueReceiving($bytes)->getMessage(),
        );
    }

    public function test_it_should_reject_a_malformed_search_result_entry_as_the_type_graph_does(): void
    {
        $bytes = (new LdapEncoder())->encode(Asn1::sequence(
            Asn1::integer(3),
            Asn1::application(SearchResultEntry::TAG_NUMBER, Asn1::sequence(
                Asn1::octetString('cn=foo,dc=bar'),
                Asn1::sequenceOf(Asn1::sequence(
                    Asn1::octetString('cn'),
                    Asn1::setOf(Asn1::integer(1)),
                )),
            )),
        ));

        $this->expectException(MessageDecodeException::class);
        $this->expectExceptionMessage('The search result entry is malformed.');

        $this->queueReceiving($bytes)->getMessage();
    }

    public function test_it_should_reject_a_search_result_entry_with_an_out_of_range_message_id(): void
    {
        $bytes = (new LdapEncoder())->encode(Asn1::sequence(
            Asn1::integer(LdapMessage::MAX_INT + 1),
            Asn1::application(SearchResultEntry::TAG_NUMBER, Asn1::sequence(
                Asn1::octetString('cn=foo,dc=bar'),
                Asn1::sequenceOf(),
            )),
        ));

        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage('The LDAP message ID is outside the range it is permitted to use.');

        $this->queueReceiving($bytes)->getMessage();
    }

    private function encodeSearchResultEntry(
        int $messageId,
        Control ...$controls,
    ): string {
        $entry = Entry::fromArray(
            'cn=foo,dc=bar',
            [
                'cn' => ['foo'],
                'objectClass' => ['top', 'person'],
                'description' => [
                    str_repeat(
                        'd',
                        200,
                    ),
                ],
            ],
        );

        return (new LdapEncoder())->encode((new LdapMessageResponse(
            $messageId,
            new SearchResultEntry($entry),
            ...$controls,
        ))->toAsn1());
    }

    private static function encodeAnswer(int $messageId): string
    {
        return (new LdapEncoder())->encode((new LdapMessageResponse(
            $messageId,
            new DeleteResponse(ResultCode::SUCCESS),
        ))->toAsn1());
    }

    private static function encodeNotification(string $oid): string
    {
        return (new LdapEncoder())->encode((new LdapMessageResponse(
            0,
            new ExtendedResponse(
                new LdapResult(
                    ResultCode::PROTOCOL_ERROR,
                    '',
                    'The request is too large.',
                ),
                $oid,
            ),
        ))->toAsn1());
    }

    /**
     * A queue whose sends fail, with the given bytes already received from a server that then closed the connection.
     */
    private function queueFailingToSend(
        ConnectionException $failure,
        string $pending,
    ): ClientQueue {
        $socket = $this->createMock(Socket::class);
        $socket
            ->method('write')
            ->willThrowException($failure);
        $socket
            ->method('readAvailable')
            ->willReturnOnConsecutiveCalls(
                $pending,
                '',
            );
        $socket
            ->method('read')
            ->willReturn(false);

        $pool = $this->createMock(SocketPool::class);
        $pool
            ->method('connect')
            ->willReturn($socket);

        return new ClientQueue(
            $pool,
            $this->messageDecoder,
        );
    }

    private function queueCountingConnects(int &$connects): ClientQueue
    {
        $pool = $this->createMock(SocketPool::class);
        $pool
            ->method('connect')
            ->willReturnCallback(function () use (&$connects): Socket {
                $connects++;

                return $this->createMock(Socket::class);
            });
        $this->mockEncoder
            ->method('encode')
            ->willReturn('foo');

        return new ClientQueue(
            $pool,
            $this->messageDecoder,
            $this->mockEncoder,
        );
    }

    private function queueReceiving(string ...$reads): ClientQueue
    {
        $responses = array_values($reads);
        $responses[] = false;

        $socket = $this->createMock(Socket::class);
        $socket
            ->method('read')
            ->willReturnOnConsecutiveCalls(...$responses);

        $pool = $this->createMock(SocketPool::class);
        $pool
            ->method('connect')
            ->willReturn($socket);

        return new ClientQueue(
            $pool,
            $this->messageDecoder,
        );
    }

    private function decodedThroughTheTypeGraph(string $bytes): LdapMessageResponse
    {
        return $this->messageDecoder->decode((new LdapEncoder())->decode($bytes));
    }
}
