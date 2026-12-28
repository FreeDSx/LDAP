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

use Closure;
use FreeDSx\Asn1\Asn1;
use FreeDSx\Asn1\Exception\EncoderException;
use FreeDSx\Asn1\Exception\PduDepthException;
use FreeDSx\Asn1\Exception\PduElementsException;
use FreeDSx\Asn1\Exception\PduLengthException;
use FreeDSx\Asn1\Type\AbstractType;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\Sorting\SortingControl;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Control\Sync\SyncStateControl;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\Request\CancelRequest;
use FreeDSx\Ldap\Operation\Request\DeleteRequest;
use FreeDSx\Ldap\Operation\Request\UnbindRequest;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Response\DeleteResponse;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Protocol\Decoder\RequestMessageDecoder;
use FreeDSx\Ldap\Protocol\LdapEncoder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Exception\MessageDecodeException;
use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\Exception\RequestRefusedException;
use FreeDSx\Ldap\Exception\RequestSizeExceededException;
use FreeDSx\Ldap\Exception\RequestValidationException;
use FreeDSx\Ldap\Protocol\Queue\Budget\BudgetShare;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequests;
use FreeDSx\Ldap\Protocol\Queue\Budget\IdentityShare;
use FreeDSx\Ldap\Protocol\Queue\Budget\RequestBudget;
use FreeDSx\Ldap\Protocol\Queue\DecodeAllocation;
use FreeDSx\Ldap\Protocol\Queue\RequestArrival;
use FreeDSx\Ldap\Protocol\Queue\RequestLimits;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseChunk;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ConnectionLease\ConnectionLeaseInterface;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsFlushInterface;
use FreeDSx\Ldap\Server\Metrics\Rollup\NoMetricsFlush;
use FreeDSx\Ldap\Server\System\Resources\ProcessHeap;
use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Socket\Exception\ConnectionException;
use FreeDSx\Socket\Exception\ReadTimeoutException;
use FreeDSx\Socket\Exception\WriteTimeoutException;
use FreeDSx\Socket\Queue\Message;
use FreeDSx\Socket\Socket;
use FreeDSx\Socket\SocketOptions;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;
use Tests\Support\FreeDSx\Ldap\Protocol\Queue\Response\RecordingInterceptor;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\CallbackSleeper;
use Tests\Support\FreeDSx\Ldap\Server\Metrics\CountingMetricsFlush;
use Tests\Support\FreeDSx\Ldap\Server\System\Resources\ScriptedProcessHeap;
use Tests\Support\FreeDSx\Ldap\Server\System\Resources\UnchangingProcessHeap;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Throwable;
use WeakReference;

final class ServerQueueTest extends TestCase
{
    use ServerContainerTrait;

    private ServerQueue $subject;

    private Socket&MockObject $mockSocket;

    private LdapEncoder&MockObject $mockEncoder;

    private RequestMessageDecoder $messageDecoder;

    private ServerAuthorization $authorization;

    private RequestLimits $limits;

    private SystemResources&MockObject $resources;

    private RequestBudget $budget;

    private BudgetShare $otherIdentity;

    protected function setUp(): void
    {
        $this->mockSocket = $this->createMock(Socket::class);
        $this->mockEncoder = $this->createMock(LdapEncoder::class);
        $this->messageDecoder = $this->fromContainer(RequestMessageDecoder::class);
        $this->authorization = new ServerAuthorization(new AuthSettings());
        $this->limits = new RequestLimits($this->authorization);
        $this->resources = $this->createMock(SystemResources::class);
        $this->budget = new RequestBudget(
            new CallbackSleeper(),
            $this->resources,
        );
        $this->otherIdentity = new BudgetShare(
            'dn:cn=other,dc=foo,dc=bar',
            PHP_INT_MAX,
        );

        $this->subject = new ServerQueue(
            $this->mockSocket,
            $this->messageDecoder,
            $this->arrival(),
            $this->mockEncoder,
        );
    }

    public function test_a_stream_started_while_another_write_holds_the_connection_is_refused_without_writing(): void
    {
        $refused = null;
        $this->mockEncoder
            ->method('encode')
            ->willReturn('foo');
        $this->mockSocket
            ->expects(self::once())
            ->method('write')
            ->willReturnCallback(function () use (&$refused): Socket {
                try {
                    $this->subject->sendMessages([new LdapMessageResponse(
                        2,
                        new DeleteResponse(0),
                    )]);
                } catch (ConnectionException $e) {
                    $refused = $e;
                }

                return $this->mockSocket;
            });

        $this->subject->sendMessage(new LdapMessageResponse(
            1,
            new DeleteResponse(0),
        ));

        self::assertInstanceOf(
            ConnectionException::class,
            $refused,
        );
    }

    public function test_a_queue_whose_writes_went_out_has_no_failed_write(): void
    {
        $this->mockEncoder
            ->method('encode')
            ->willReturn('foo');

        $this->subject->sendMessage(new LdapMessageResponse(
            1,
            new DeleteResponse(0),
        ));

        self::assertFalse($this->subject->hasFailedWrite());
    }

    public function test_a_write_the_socket_did_not_finish_leaves_a_failed_write(): void
    {
        $this->failWrite();

        self::assertTrue($this->subject->hasFailedWrite());
    }

    public function test_a_send_after_a_failed_write_fails_the_same_way_without_writing(): void
    {
        $failure = $this->failWrite();

        $this->expectExceptionObject($failure);

        $this->subject->sendMessage(new LdapMessageResponse(
            2,
            new DeleteResponse(0),
        ));
    }

    public function test_a_failed_write_is_rethrown_when_asked(): void
    {
        $failure = $this->failWrite();

        $this->expectExceptionObject($failure);

        $this->subject->throwIfWriteFailed();
    }

    public function test_a_write_that_failed_without_timing_out_is_not_rethrown_as_a_timeout(): void
    {
        $this->failWrite(new ConnectionException('Unable to write to the socket.'));

        try {
            $this->subject->throwIfWriteFailed();
            self::fail('The failed write should have been rethrown.');
        } catch (ConnectionException $e) {
            self::assertSame(
                [ConnectionException::class, 'Unable to write to the socket.'],
                [$e::class, $e->getMessage()],
            );
        }
    }

    public function test_nothing_is_thrown_when_asked_and_no_write_failed(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->throwIfWriteFailed();
    }

    public function test_a_latched_write_failure_keeps_nothing_the_failed_write_was_sent_with(): void
    {
        $ignoreArgs = (string) ini_get('zend.exception_ignore_args');
        ini_set(
            'zend.exception_ignore_args',
            '0',
        );
        $this->mockEncoder
            ->method('encode')
            ->willReturn('foo');
        $this->mockSocket
            ->method('write')
            ->willReturnCallback(static function (): never {
                throw new WriteTimeoutException('The write operation timed out after 30 seconds.');
            });
        $response = new LdapMessageResponse(
            1,
            new DeleteResponse(0),
        );
        $sent = WeakReference::create($response);

        try {
            $this->subject->sendMessage($response);
        } catch (WriteTimeoutException) {
        } finally {
            ini_set(
                'zend.exception_ignore_args',
                $ignoreArgs,
            );
        }
        unset($response);

        self::assertTrue($this->subject->hasFailedWrite());
        self::assertNull($sent->get());
    }

    public function test_a_response_sent_while_another_is_going_out_is_not_written_into_the_middle_of_it(): void
    {
        $this->mockEncoder
            ->method('encode')
            ->willReturn(str_repeat('f', 8000));

        $log = new CallLog();

        $this->mockSocket
            ->method('write')
            ->willReturnCallback(function () use ($log) {
                $log->record('start');

                // Stands in for the signal handler, which sends from inside the write it interrupted.
                if (count($log->entries) === 1) {
                    $this->subject->sendMessage(new LdapMessageResponse(
                        0,
                        new DeleteResponse(0),
                    ));
                }

                $log->record('end');

                return $this->mockSocket;
            });

        $this->subject->sendMessage(
            new LdapMessageResponse(1, new DeleteResponse(0)),
            new LdapMessageResponse(2, new DeleteResponse(0)),
        );

        $alternating = [];

        foreach (array_keys($log->entries) as $index) {
            $alternating[] = $index % 2 === 0
                ? 'start'
                : 'end';
        }

        self::assertSame(
            $alternating,
            $log->entries,
            'A response was written while another was still going out.',
        );
    }

    public function test_a_close_while_a_response_is_going_out_waits_until_it_has_been_written(): void
    {
        $this->mockEncoder
            ->method('encode')
            ->willReturn(str_repeat('f', 8000));

        $log = new CallLog();

        $this->mockSocket
            ->method('write')
            ->willReturnCallback(function () use ($log) {
                $log->record('write');

                if (count($log->entries) === 1) {
                    $this->subject->close();
                }

                return $this->mockSocket;
            });
        $this->mockSocket
            ->method('close')
            ->willReturnCallback(function () use ($log) {
                $log->record('close');

                return $this->mockSocket;
            });

        $this->subject->sendMessage(
            new LdapMessageResponse(1, new DeleteResponse(0)),
            new LdapMessageResponse(2, new DeleteResponse(0)),
        );

        self::assertSame(
            'close',
            end($log->entries),
            'The socket was closed while a response was still going out.',
        );
        self::assertCount(
            1,
            array_keys($log->entries, 'close', true),
        );
    }

    public function test_a_close_while_streaming_stops_the_responses_that_have_not_been_sent(): void
    {
        $this->mockEncoder
            ->method('encode')
            ->willReturn(str_repeat('f', 8000));

        $log = new CallLog();
        $responses = (function () use ($log): Generator {
            foreach (range(1, 20) as $id) {
                $log->record("entry-{$id}");

                yield new LdapMessageResponse(
                    $id,
                    new DeleteResponse(0),
                );
            }
        })();

        $this->mockSocket
            ->method('write')
            ->willReturnCallback(function () {
                $this->subject->close();

                return $this->mockSocket;
            });

        $this->subject->sendMessages($responses);

        self::assertLessThan(
            20,
            count($log->entries),
            'The whole result set was produced even though the session was ending.',
        );
    }

    public function test_a_batch_is_freed_before_the_first_write(): void
    {
        $this->mockEncoder
            ->method('encode')
            ->willReturn($this->bytes(8192));

        $chunk = new ResponseChunk(3);
        $references = [];
        foreach ($this->batchOfThree() as $response) {
            $chunk->add($response);
            $references[] = WeakReference::create($response);
        }
        unset($response);
        $alive = [];
        $this->mockSocket
            ->method('write')
            ->willReturnCallback(function () use ($references, &$alive) {
                $alive[] = count(array_filter(
                    $references,
                    static fn(WeakReference $reference): bool => $reference->get() !== null,
                ));

                return $this->mockSocket;
            });

        $this->subject->sendMessages($chunk->take());

        self::assertSame(
            [0, 0, 0],
            $alive,
        );
    }

    public function test_a_close_while_a_batch_goes_out_stops_the_responses_that_have_not_been_sent(): void
    {
        $this->mockEncoder
            ->method('encode')
            ->willReturn($this->bytes(8192));
        $writes = 0;
        $this->mockSocket
            ->method('write')
            ->willReturnCallback(function () use (&$writes) {
                $writes++;
                $this->subject->close();

                return $this->mockSocket;
            });

        $this->subject->sendMessages($this->batchOfThree());

        self::assertSame(
            1,
            $writes,
        );
    }

    public function test_a_close_part_way_through_a_batch_of_large_messages_ends_it_after_a_whole_message(): void
    {
        $encoded = 0;
        $this->mockEncoder
            ->method('encode')
            ->willReturnCallback(function () use (&$encoded): string {
                $encoded++;

                return $this->bytes(70_000);
            });
        $written = 0;
        $this->mockSocket
            ->method('write')
            ->willReturnCallback(function (string $bytes) use (&$written) {
                $written += strlen($bytes);
                if ($written > 70_000) {
                    $this->subject->close();
                }

                return $this->mockSocket;
            });

        $this->subject->sendMessages($this->batchOfThree());

        self::assertSame(
            140_000,
            $written,
        );
        self::assertSame(
            2,
            $encoded,
        );
    }

    public function test_the_rest_of_a_batch_of_large_messages_is_encoded_after_the_first_ones_are_written(): void
    {
        $encoded = 0;
        $this->mockEncoder
            ->method('encode')
            ->willReturnCallback(function () use (&$encoded): string {
                $encoded++;

                return $this->bytes(65536);
            });
        $encodedAtWrite = [];
        $this->mockSocket
            ->method('write')
            ->willReturnCallback(function () use (&$encoded, &$encodedAtWrite) {
                $encodedAtWrite[$encoded] = true;

                return $this->mockSocket;
            });

        $this->subject->sendMessages($this->batchOfThree());

        self::assertSame(
            [1, 2, 3],
            array_keys($encodedAtWrite),
        );
    }

    public function test_only_whole_messages_are_written_of_a_batch_that_fails_after_the_first_write(): void
    {
        $encoded = 0;
        $this->mockEncoder
            ->method('encode')
            ->willReturnCallback(function () use (&$encoded): string {
                if (++$encoded === 2) {
                    throw new EncoderException('The value cannot be encoded.');
                }

                return $this->bytes(70_000);
            });
        $written = 0;
        $this->mockSocket
            ->method('write')
            ->willReturnCallback(function (string $bytes) use (&$written) {
                $written += strlen($bytes);

                return $this->mockSocket;
            });

        try {
            $this->subject->sendMessages($this->batchOfThree());
            self::fail('The failure to encode was not thrown.');
        } catch (ProtocolException) {
        }

        self::assertSame(
            70_000,
            $written,
        );
    }

    public function test_nothing_is_written_of_a_batch_that_cannot_be_encoded(): void
    {
        $encoded = 0;
        $this->mockEncoder
            ->method('encode')
            ->willReturnCallback(function () use (&$encoded): string {
                if (++$encoded === 3) {
                    throw new EncoderException('The value cannot be encoded.');
                }

                return $this->bytes(5000);
            });
        $this->mockSocket
            ->expects(self::never())
            ->method('write');

        $this->expectException(ProtocolException::class);

        $this->subject->sendMessages($this->batchOfThree());
    }

    public function test_it_records_bytes_sent_for_each_outgoing_message(): void
    {
        $recorder = new StoredMetricsRecorder();
        $encoder = $this->createMock(LdapEncoder::class);
        $encoder->method('encode')->willReturn('abcdef');
        $socket = $this->createMock(Socket::class);

        $queue = new ServerQueue(
            $socket,
            $this->messageDecoder,
            $this->arrival(),
            $encoder,
            metricsRecorder: $recorder,
        );
        $queue->sendMessage(new LdapMessageResponse(
            1,
            new DeleteResponse(0),
        ));

        self::assertSame(
            6,
            $recorder->snapshot()->traffic->bytesSent,
        );
    }

    public function test_it_records_bytes_received_for_each_decoded_request(): void
    {
        $recorder = new StoredMetricsRecorder();
        $request = self::encodedDelete(1);
        $queue = new ServerQueue(
            $this->socketHanding([$request]),
            $this->messageDecoder,
            $this->arrival(),
            metricsRecorder: $recorder,
        );

        $queue->getMessage();

        self::assertSame(
            strlen($request),
            $recorder->snapshot()->traffic->bytesReceived,
        );
    }

    public function test_only_the_rest_of_a_request_is_waited_on_for_no_longer_than_the_read_timeout(): void
    {
        $timeouts = [];
        $queue = $this->queueReading(
            self::chunksOf(
                self::encodedDelete(1),
                5,
                5,
            ),
            $this->withReadTimeout(30),
            $timeouts,
        );

        $queue->getMessage();

        self::assertNull($timeouts[0]);
        self::assertGreaterThan(
            29.9,
            $timeouts[1],
        );
        self::assertLessThanOrEqual(
            30.0,
            $timeouts[1],
        );
        self::assertLessThanOrEqual(
            $timeouts[1],
            $timeouts[2],
        );
    }

    public function test_each_request_has_the_whole_read_timeout_to_arrive(): void
    {
        $first = self::encodedDelete(1);
        $timeouts = [];
        $queue = $this->queueReading(
            self::chunksOf(
                $first . self::encodedDelete(2),
                5,
                strlen($first),
            ),
            $this->withReadTimeout(30),
            $timeouts,
        );

        $queue->getMessage();
        usleep(50_000);
        $queue->getMessage();

        self::assertGreaterThan(
            29.99,
            $timeouts[2],
        );
    }

    public function test_a_request_read_ahead_during_a_response_is_waited_on_for_no_longer_than_the_read_timeout(): void
    {
        $timeouts = [];
        $queue = $this->queueReading(
            self::chunksOf(
                self::encodedDelete(3),
                5,
            ),
            $this->withReadTimeout(30),
            $timeouts,
        );

        $this->readAheadAndBuffer($queue);

        self::assertGreaterThan(
            29.9,
            $timeouts[1],
        );
        self::assertLessThanOrEqual(
            30.0,
            $timeouts[1],
        );
    }

    public function test_a_request_that_does_not_arrive_in_time_names_the_read_timeout(): void
    {
        $queue = $this->queueReading(
            [
                self::chunksOf(
                    self::encodedDelete(1),
                    5,
                )[0],
                new ReadTimeoutException('The read did not complete within its timeout of 0 seconds.'),
            ],
            $this->withReadTimeout(30),
        );

        $this->expectException(ReadTimeoutException::class);
        $this->expectExceptionMessage('The request did not finish arriving within 30 seconds.');

        $queue->getMessage();
    }

    public function test_metrics_waiting_to_be_sent_go_once_no_request_arrives_in_their_wait_and_the_read_goes_on(): void
    {
        $timeouts = [];
        $metrics = new CountingMetricsFlush(0.05);
        $queue = $this->queueFor(
            $this->socketHanding(
                [
                    new ReadTimeoutException('The read did not complete within its timeout of 0.05 seconds.'),
                    self::encodedDelete(1),
                ],
                $timeouts,
            ),
            metrics: $metrics,
        );

        $message = $queue->getMessage();

        self::assertSame(
            [
                1,
                1,
                [0.05, null],
            ],
            [
                $message->getMessageId(),
                $metrics->flushes(),
                $timeouts,
            ],
        );
    }

    public function test_a_request_arriving_within_the_wait_for_metrics_is_read_without_sending_them(): void
    {
        $timeouts = [];
        $metrics = new CountingMetricsFlush(0.05);
        $queue = $this->queueFor(
            $this->socketHanding(
                [self::encodedDelete(1)],
                $timeouts,
            ),
            metrics: $metrics,
        );

        $message = $queue->getMessage();

        self::assertSame(
            [
                1,
                0,
                [0.05],
            ],
            [
                $message->getMessageId(),
                $metrics->flushes(),
                $timeouts,
            ],
        );
    }

    public function test_the_rest_of_a_request_is_waited_on_for_its_read_timeout_rather_than_the_wait_for_metrics(): void
    {
        $timeouts = [];
        $metrics = new CountingMetricsFlush(0.05);
        $queue = $this->queueFor(
            $this->socketHanding(
                self::chunksOf(
                    self::encodedDelete(1),
                    5,
                ),
                $timeouts,
            ),
            $this->withReadTimeout(30),
            metrics: $metrics,
        );

        $queue->getMessage();

        self::assertSame(
            [
                0,
                0.05,
            ],
            [
                $metrics->flushes(),
                $timeouts[0],
            ],
        );
        self::assertGreaterThan(
            29.9,
            $timeouts[1],
        );
    }

    /**
     * @param Closure(ServerQueue): mixed $read
     */
    #[DataProvider('requestReadProvider')]
    public function test_a_partly_received_request_counts_against_the_process_budget_at_what_its_declared_bytes_hold(
        Closure $read,
    ): void {
        $queue = $this->queueReading(
            [self::partOfEncodedDelete(5)],
            heldSize: 100_000,
        );

        try {
            $read($queue);
            self::fail('The connection should have ended before the request arrived.');
        } catch (ConnectionException) {
            self::assertSame(
                self::admissionOfEncodedDelete(),
                $this->budget->held(),
            );
        }
    }

    public function test_a_decoded_request_counts_against_the_process_budget_while_it_is_alive(): void
    {
        $queue = $this->queueReading(
            [self::encodedDelete(1)],
            heldSize: 100_000,
        );

        $message = $queue->getMessage();
        $held = $this->budget->held();
        unset($message);

        self::assertGreaterThan(
            0,
            $held,
        );
        self::assertSame(
            0,
            $this->budget->held(),
        );
    }

    public function test_a_decoded_request_is_held_at_what_the_heap_shows_it_allocated(): void
    {
        self::assertSame(
            2_000,
            $this->heldAfterReading(8_000) - $this->heldAfterReading(6_000),
        );
    }

    public function test_a_decoded_request_counts_the_elements_of_its_nested_parts(): void
    {
        $request = self::encodedSortRequest();
        $queue = $this->queueReading(
            [$request],
            heldSize: 100_000,
        );

        $message = $queue->getMessage();

        self::assertSame(
            HeldRequests::estimate(
                strlen($request),
                18,
            ),
            $this->budget->held(),
        );
        self::assertSame(
            5,
            $message->getMessageId(),
        );
    }

    public function test_reading_more_of_a_request_waits_until_the_process_has_room(): void
    {
        $reads = [];
        $readsBeforeRoom = null;
        $socket = $this->socketHanding(
            self::chunksOf(
                self::encodedRequestPastTheReadAheadBytes(),
                5_000,
            ),
            $reads,
        );
        $socket->method('getOptions')
            ->willReturn(new SocketOptions());
        $queue = $this->queueFor(
            $socket,
            heldSize: 200_000,
        );
        $otherConnections = $this->budget->reserveAnyway(
            200_000,
            $this->otherIdentity,
        );
        $this->resources
            ->expects(self::once())
            ->method('reclaimMemory')
            ->willReturnCallback(static function () use (&$otherConnections, &$reads, &$readsBeforeRoom): int {
                $readsBeforeRoom = count($reads);
                $otherConnections = null;

                return 1;
            });

        self::assertSame(
            [5, 1],
            [$queue->getMessage()->getMessageId(), $readsBeforeRoom],
        );
    }

    public function test_a_request_the_process_has_no_room_to_hold_is_refused_as_busy_on_its_message_id(): void
    {
        $otherConnections = $this->budget->reserveAnyway(
            1_000_000,
            $this->otherIdentity,
        );
        $queue = $this->queueReading(
            [self::encodedRequestPastTheReadAheadBytes()],
            heldSize: 1_000_000,
        );

        try {
            $queue->getMessage();
            self::fail('The request should have been refused.');
        } catch (RequestRefusedException $e) {
            self::assertSame(
                [5, ResultCode::BUSY, 6],
                [$e->getMessageId(), $e->getResultCode(), $e->getProtocolOpTag()],
            );
        }
    }

    public function test_a_read_after_reading_ahead_still_waits_until_the_process_has_room(): void
    {
        $request = self::encodedRequestPastTheReadAheadBytes();
        $queue = $this->queueReading(
            [
                self::encodedDelete(3),
                substr(
                    $request,
                    0,
                    5_000,
                ),
                substr(
                    $request,
                    5_000,
                ),
            ],
            heldSize: 200_000,
        );
        $this->readAheadAndBuffer($queue);
        $otherConnections = $this->budget->reserveAnyway(
            200_000,
            $this->otherIdentity,
        );
        $this->resources
            ->expects(self::once())
            ->method('reclaimMemory')
            ->willReturnCallback(static function () use (&$otherConnections): int {
                $otherConnections = null;

                return 1;
            });

        self::assertSame(
            [3, 5],
            [$queue->getMessage()->getMessageId(), $queue->getMessage()->getMessageId()],
        );
    }

    public function test_a_request_larger_than_the_process_may_hold_is_refused_as_past_the_admin_limit(): void
    {
        $queue = $this->queueReading(
            [self::encodedRequestPastTheReadAheadBytes()],
            heldSize: 50_000,
        );

        try {
            $queue->getMessage();
            self::fail('The request should have been refused.');
        } catch (RequestRefusedException $e) {
            self::assertSame(
                [5, ResultCode::ADMIN_LIMIT_EXCEEDED],
                [$e->getMessageId(), $e->getResultCode()],
            );
        }
    }

    public function test_a_search_the_process_could_hold_only_unprepared_is_refused_as_past_the_admin_limit(): void
    {
        $queue = $this->queueReading(
            [self::encoded(new LdapMessageRequest(
                5,
                Operations::search(Filters::or(...array_map(
                    static fn(int $ignored): FilterInterface => Filters::equal(
                        'description',
                        str_repeat(
                            'x',
                            200,
                        ),
                    ),
                    range(
                        1,
                        100,
                    ),
                )))->base('dc=foo,dc=bar'),
            ))],
            heldSize: 110_000,
        );

        try {
            $queue->getMessage();
            self::fail('The request should have been refused.');
        } catch (RequestRefusedException $e) {
            self::assertSame(
                [5, ResultCode::ADMIN_LIMIT_EXCEEDED],
                [$e->getMessageId(), $e->getResultCode()],
            );
        }
    }

    public function test_the_request_after_a_refused_one_is_still_read(): void
    {
        $otherConnections = $this->budget->reserveAnyway(
            1_000_000,
            $this->otherIdentity,
        );
        $queue = $this->queueReading(
            [self::encodedRequestPastTheReadAheadBytes() . self::encodedDelete(6)],
            heldSize: 1_000_000,
        );

        try {
            $queue->getMessage();
            self::fail('The request should have been refused.');
        } catch (RequestRefusedException $e) {
            self::assertSame(
                5,
                $e->getMessageId(),
            );
        }

        self::assertSame(
            6,
            $queue->getMessage()->getMessageId(),
        );
    }

    /**
     * @return iterable<string, array{Closure(ServerQueue): mixed}>
     */
    public static function readAheadProvider(): iterable
    {
        yield 'read past the buffer' => [static fn(ServerQueue $queue): mixed => $queue->readWaitingRequest()];
        yield 'poll' => [static fn(ServerQueue $queue): mixed => $queue->pollMessage()];
    }

    #[DataProvider('readAheadProvider')]
    public function test_a_request_read_ahead_that_the_process_has_no_room_to_hold_is_returned_unheld(
        Closure $readAhead,
    ): void {
        $otherConnections = $this->budget->reserveAnyway(
            999_000,
            $this->otherIdentity,
        );
        $queue = $this->queueReading(
            [self::encodedRequestPastTheReadAheadBytes()],
            heldSize: 1_000_000,
        );

        $message = $readAhead($queue);

        self::assertInstanceOf(
            LdapMessageRequest::class,
            $message,
        );
        self::assertSame(
            [5, false],
            [$message->getMessageId(), $queue->isHeld($message)],
        );
    }

    public function test_a_request_read_ahead_with_room_to_hold_it_is_held(): void
    {
        $queue = $this->queueReading(
            [self::encodedDelete(3)],
            heldSize: 1_000_000,
        );

        $message = $queue->readWaitingRequest();

        self::assertInstanceOf(
            LdapMessageRequest::class,
            $message,
        );
        self::assertTrue($queue->isHeld($message));
    }

    /**
     * @param Closure(ServerQueue): mixed $readAhead
     */
    #[DataProvider('readAheadProvider')]
    public function test_a_request_read_ahead_without_room_to_arrive_is_left_for_the_next_read_without_waiting(
        Closure $readAhead,
    ): void {
        $reads = [];
        $queue = $this->queueReading(
            self::chunksOf(
                self::encodedRequestPastTheReadAheadBytes(),
                5_000,
            ),
            heldSize: 200_000,
            timeouts: $reads,
        );
        $otherConnections = $this->budget->reserveAnyway(
            60_000,
            $this->otherIdentity,
        );
        $this->resources
            ->expects(self::never())
            ->method('reclaimMemory');

        $readAheadResult = $readAhead($queue);
        $readsAhead = count($reads);
        $otherConnections = null;

        self::assertSame(
            [null, 1, 5],
            [$readAheadResult, $readsAhead, $queue->getMessage()->getMessageId()],
        );
    }

    public function test_read_ahead_pauses_once_the_process_holds_all_it_may(): void
    {
        $queue = $this->queueReading(
            [self::encodedDelete(3)],
            heldSize: 100_000,
        );
        $otherConnections = $this->budget->reserveAnyway(
            100_000,
            $this->otherIdentity,
        );

        self::assertTrue($queue->isReadAheadPaused());
    }

    /**
     * @return iterable<string, array{Closure(ServerQueue): void}>
     */
    public static function discardProvider(): iterable
    {
        yield 'a close' => [
            static function (ServerQueue $queue): void {
                $queue->close();
            },
        ];
        yield 'an upgrade to TLS' => [
            static function (ServerQueue $queue): void {
                $queue->encrypt();
            },
        ];
    }

    /**
     * @param Closure(ServerQueue): void $discard
     */
    #[DataProvider('discardProvider')]
    public function test_a_request_discarded_part_way_through_arriving_releases_what_it_reserved(Closure $discard): void
    {
        $queue = $this->queueReading(
            [self::partOfEncodedDelete(5)],
            heldSize: 100_000,
        );

        try {
            $queue->getMessage();
            self::fail('The connection should have ended before the request arrived.');
        } catch (ConnectionException) {
            $held = $this->budget->held();
            $discard($queue);

            self::assertSame(
                [self::admissionOfEncodedDelete(), 0],
                [$held, $this->budget->held()],
            );
        }
    }

    public function test_a_refusal_carries_neither_the_request_nor_its_asn1_in_its_trace(): void
    {
        $ignoreArgs = (string) ini_get('zend.exception_ignore_args');
        ini_set(
            'zend.exception_ignore_args',
            '0',
        );
        $otherConnections = $this->budget->reserveAnyway(
            1_000_000,
            $this->otherIdentity,
        );
        $queue = $this->queueReading(
            [self::encodedRequestPastTheReadAheadBytes()],
            heldSize: 1_000_000,
        );

        try {
            $queue->getMessage();
            self::fail('The request should have been refused.');
        } catch (RequestRefusedException $e) {
            $args = array_merge(...array_map(
                static fn(array $frame): array => $frame['args'] ?? [],
                $e->getTrace(),
            ));
            self::assertSame(
                [true, []],
                [
                    $args !== [],
                    array_filter(
                        $args,
                        static fn(mixed $arg): bool => $arg instanceof LdapMessageRequest
                            || $arg instanceof Message
                            || $arg instanceof AbstractType,
                    ),
                ],
            );
        } finally {
            ini_set(
                'zend.exception_ignore_args',
                $ignoreArgs,
            );
        }
    }

    public function test_reading_past_the_buffer_returns_null_when_no_request_has_arrived(): void
    {
        self::assertNull($this->queueReading([])->readWaitingRequest());
    }

    /**
     * @return iterable<string, array{RequestInterface, Closure(ServerQueue): mixed}>
     */
    public static function zeroMessageIdReadAheadProvider(): iterable
    {
        yield 'a cancel read past the buffer' => [
            new CancelRequest(2),
            static fn(ServerQueue $queue): mixed => $queue->readWaitingRequest(),
        ];
        yield 'an unrelated request read past the buffer' => [
            new DeleteRequest('dc=foo,dc=bar'),
            static fn(ServerQueue $queue): mixed => $queue->readWaitingRequest(),
        ];
        yield 'a polled request' => [
            new DeleteRequest('dc=foo,dc=bar'),
            static fn(ServerQueue $queue): mixed => $queue->pollMessage(),
        ];
    }

    /**
     * @param Closure(ServerQueue): mixed $readAhead
     */
    #[DataProvider('zeroMessageIdReadAheadProvider')]
    public function test_a_request_read_ahead_with_a_zero_message_id_is_refused(
        RequestInterface $request,
        Closure $readAhead,
    ): void {
        $queue = $this->queueReading([self::encoded(new LdapMessageRequest(
            0,
            $request,
        ))]);

        self::expectException(RequestValidationException::class);
        self::expectExceptionMessage('The message ID 0 cannot be used in a client request.');

        $readAhead($queue);
    }

    public function test_reading_past_the_buffer_returns_the_request_behind_one_already_buffered(): void
    {
        $queue = $this->queueReading([self::encoded(
            new LdapMessageRequest(
                5,
                new DeleteRequest('dc=foo,dc=bar'),
            ),
            new LdapMessageRequest(
                6,
                new CancelRequest(2),
            ),
        )]);

        $this->readAheadAndBuffer($queue);

        self::assertSame(
            6,
            $queue->readWaitingRequest()?->getMessageId(),
        );
    }

    public function test_poll_returns_null_when_nothing_is_waiting(): void
    {
        self::assertNull($this->queueReading([])->pollMessage());
    }

    public function test_poll_takes_a_buffered_message_before_reading_the_socket_and_holds_neither(): void
    {
        $queue = $this->queueReading([self::encoded(
            new LdapMessageRequest(
                5,
                new DeleteRequest('dc=foo,dc=bar'),
            ),
            new LdapMessageRequest(
                6,
                new DeleteRequest('dc=foo,dc=bar'),
            ),
        )]);
        $this->readAheadAndBuffer($queue);

        $buffered = $queue->pollMessage();
        $read = $queue->pollMessage();
        $nothing = $queue->pollMessage();

        self::assertSame(
            5,
            $buffered?->getMessageId(),
        );
        self::assertSame(
            6,
            $read?->getMessageId(),
        );
        self::assertNull($nothing);
    }

    public function test_encrypt_discards_plaintext_pipelined_behind_the_upgrade(): void
    {
        $queue = $this->queueReading([self::encoded(
            new LdapMessageRequest(
                1,
                new ExtendedRequest(ExtendedRequest::OID_START_TLS),
            ),
            new LdapMessageRequest(
                2,
                new DeleteRequest('dc=foo,dc=bar'),
            ),
        )]);

        self::assertSame(
            1,
            $queue->getMessage()->getMessageId(),
        );
        self::assertTrue(
            $queue->hasBufferedInput(),
            'The pipelined second PDU should be buffered ahead of the upgrade.',
        );

        $queue->encrypt();

        self::assertFalse(
            $queue->hasBufferedInput(),
            'Plaintext read before the upgrade must not survive it.',
        );

        $this->expectException(ConnectionException::class);

        $queue->getMessage();
    }

    public function test_encrypt_discards_requests_read_ahead_behind_the_upgrade(): void
    {
        $queue = $this->queueReading([self::encodedDelete(5)]);
        $this->readAheadAndBuffer($queue);

        self::assertTrue($queue->hasBufferedInput());

        $queue->encrypt();

        self::assertFalse($queue->hasBufferedInput());

        $this->expectException(ConnectionException::class);

        $queue->getMessage();
    }

    public function test_the_storage_connection_is_released_before_waiting_for_a_request(): void
    {
        $log = new CallLog();
        $queue = $this->queueLogging(
            $log,
            [self::encodedDelete(5)],
        );

        $queue->getMessage();

        self::assertSame(
            ['release', 'read'],
            $log->entries,
        );
    }

    public function test_the_storage_connection_is_kept_when_a_request_already_waits(): void
    {
        $log = new CallLog();
        $queue = $this->queueLogging(
            $log,
            [],
        );
        $queue->requeue(new LdapMessageRequest(
            6,
            new UnbindRequest(),
        ));

        $queue->getMessage();

        self::assertSame(
            [],
            $log->entries,
        );
    }

    public function test_the_storage_connection_is_released_before_the_tls_handshake(): void
    {
        $log = new CallLog();
        $queue = $this->queueLogging(
            $log,
            [],
        );

        $queue->encrypt();

        self::assertSame(
            ['release', 'handshake'],
            $log->entries,
        );
    }

    public function test_a_request_read_ahead_and_discarded_by_the_upgrade_releases_what_it_held(): void
    {
        $queue = $this->queueReading(
            [self::encodedDelete(5)],
            heldSize: 100_000,
        );
        $this->readAheadAndBuffer($queue);
        $held = $this->budget->held();

        $queue->encrypt();

        self::assertSame(
            [true, 0],
            [$held > 0, $this->budget->held()],
        );
    }

    public function test_input_is_discarded_until_the_client_closes_without_keeping_the_storage_connection(): void
    {
        $log = new CallLog();
        $queue = $this->queueLogging(
            $log,
            ['foo', self::encodedDelete(5)],
        );

        $queue->discardInput(60.0);

        self::assertSame(
            [
                ['release', 'read', 'read', 'read'],
                false,
            ],
            [
                $log->entries,
                $queue->hasBufferedInput(),
            ],
        );
    }

    public function test_discarding_input_ends_with_its_time_while_the_client_stays_connected(): void
    {
        $this->mockSocket
            ->expects(self::once())
            ->method('read')
            ->with(self::logicalAnd(
                self::greaterThan(0.0),
                self::lessThanOrEqual(60.0),
            ))
            ->willThrowException(new ReadTimeoutException('The read did not complete within its timeout.'));

        $this->subject->discardInput(60.0);
    }

    public function test_no_input_is_discarded_once_the_time_has_passed(): void
    {
        $this->mockSocket
            ->expects(self::never())
            ->method('read');

        $this->subject->discardInput(0.0);
    }

    public function test_discarding_input_releases_the_requests_read_ahead(): void
    {
        $queue = $this->queueReading(
            [self::encodedDelete(5)],
            heldSize: 100_000,
        );
        $this->readAheadAndBuffer($queue);
        $held = $this->budget->held();

        $queue->discardInput(0.0);

        self::assertSame(
            [true, 0, false],
            [$held > 0, $this->budget->held(), $queue->hasBufferedInput()],
        );
    }

    public function test_it_writes_a_message_larger_than_the_send_buffer_without_an_oversized_write(): void
    {
        $encoder = new LdapEncoder();
        $writes = [];

        $socket = $this->createMock(Socket::class);
        $socket->method('write')
            ->willReturnCallback(function (string $bytes) use (&$writes, $socket): Socket {
                $writes[] = $bytes;

                return $socket;
            });

        $response = new LdapMessageResponse(
            1,
            new DeleteResponse(
                0,
                'dc=foo,dc=bar',
                str_repeat('a', 32768),
            ),
        );

        $this->queueFor($socket)->sendMessage($response);

        foreach ($writes as $write) {
            self::assertLessThanOrEqual(
                8192,
                strlen($write),
                'A residual larger than the buffer means the flush left bytes behind to recopy.',
            );
        }

        self::assertSame(
            $encoder->encode($response->toAsn1()),
            implode('', $writes),
        );
    }

    public function test_read_ahead_pauses_once_the_buffered_requests_reach_the_byte_limit(): void
    {
        $queue = $this->queueReading([self::encodedRequestPastTheReadAheadBytes()]);

        $this->readAheadAndBuffer($queue);

        self::assertTrue($queue->isReadAheadPaused());
    }

    public function test_read_ahead_resumes_once_the_buffered_requests_are_taken(): void
    {
        $queue = $this->queueReading([self::encodedRequestPastTheReadAheadBytes()]);

        $this->readAheadAndBuffer($queue);
        $queue->getMessage();

        self::assertFalse($queue->isReadAheadPaused());
    }

    public function test_get_message_drains_pending_before_reading_socket(): void
    {
        $reads = [];
        $queue = $this->queueReading(
            [self::encodedDelete(5)],
            timeouts: $reads,
        );
        $this->readAheadAndBuffer($queue);

        $result = $queue->getMessage();

        self::assertSame(
            5,
            $result->getMessageId(),
        );
        self::assertCount(
            1,
            $reads,
        );
    }

    public function test_a_requeued_message_is_read_before_anything_already_pending(): void
    {
        $queue = $this->queueReading([self::encodedDelete(5)]);
        $this->readAheadAndBuffer($queue);

        $queue->requeue(new LdapMessageRequest(
            6,
            new UnbindRequest(),
        ));

        self::assertSame(
            6,
            $queue->getMessage()->getMessageId(),
        );
        self::assertSame(
            5,
            $queue->getMessage()->getMessageId(),
        );
    }

    public function test_a_buffered_message_is_read_after_those_already_pending(): void
    {
        $queue = $this->queueReading([self::encodedDelete(5)]);
        $this->readAheadAndBuffer($queue);

        $queue->buffer(new LdapMessageRequest(
            6,
            new CancelRequest(2),
        ));

        self::assertSame(
            5,
            $queue->getMessage()->getMessageId(),
        );
        self::assertSame(
            6,
            $queue->getMessage()->getMessageId(),
        );
    }

    public function test_it_should_reject_a_request_whose_declared_length_exceeds_the_max_receive_size(): void
    {
        $queue = $this->queueReading(
            [(string) hex2bin('3084000000c8')],
            new RequestLimits(
                authorization: $this->authorization,
                maxSize: 100,
            ),
        );

        $this->expectException(RequestSizeExceededException::class);

        $queue->getMessage();
    }

    public function test_a_request_whose_tag_number_takes_more_than_one_octet_is_a_protocol_failure_at_once(): void
    {
        $queue = $this->queueReading([(string) hex2bin('1f81')]);

        $this->expectException(ProtocolException::class);

        $queue->getMessage();
    }

    public function test_it_should_refuse_a_request_holding_more_elements_than_the_limit(): void
    {
        $queue = $this->queueReading(
            [self::encodedDelete(5)],
            new RequestLimits(
                authorization: $this->authorization,
                maxElements: 1,
            ),
        );

        try {
            $queue->getMessage();
            self::fail('The request should have been refused.');
        } catch (RequestSizeExceededException $e) {
            self::assertInstanceOf(
                PduElementsException::class,
                $e->getPrevious(),
            );
        }
    }

    public function test_it_should_decode_a_request_holding_exactly_the_element_limit(): void
    {
        $queue = $this->queueReading(
            [self::encodedDelete(5)],
            new RequestLimits(
                authorization: $this->authorization,
                maxElements: 2,
            ),
        );

        self::assertSame(
            5,
            $queue->getMessage()->getMessageId(),
        );
    }

    public function test_it_should_answer_a_request_whose_nested_parts_run_past_what_the_main_decode_left(): void
    {
        $queue = $this->queueReading(
            [self::encodedSortRequest()],
            new RequestLimits(
                authorization: $this->authorization,
                maxElements: 17,
            ),
        );

        try {
            $queue->getMessage();
            self::fail('The request should have been answered as past the element limit.');
        } catch (MessageDecodeException $e) {
            self::assertSame(
                [5, ResultCode::ADMIN_LIMIT_EXCEEDED],
                [$e->getMessageId(), $e->getResultCode()],
            );
        }
    }

    public function test_it_should_decode_a_request_whose_nested_parts_fit_what_the_main_decode_left(): void
    {
        $queue = $this->queueReading(
            [self::encodedSortRequest()],
            new RequestLimits(
                authorization: $this->authorization,
                maxElements: 18,
            ),
        );

        self::assertSame(
            5,
            $queue->getMessage()->getMessageId(),
        );
    }

    /**
     * @return iterable<string, array{Closure(ServerQueue): mixed}>
     */
    public static function requestReadProvider(): iterable
    {
        yield 'a read' => [static fn(ServerQueue $queue): mixed => $queue->getMessage()];
        yield 'a read past the buffer' => [static fn(ServerQueue $queue): mixed => $queue->readWaitingRequest()];
        yield 'a poll' => [static fn(ServerQueue $queue): mixed => $queue->pollMessage()];
    }

    /**
     * @param Closure(ServerQueue): mixed $read
     */
    #[DataProvider('requestReadProvider')]
    public function test_a_request_nested_past_the_decode_depth_limit_is_a_protocol_failure(Closure $read): void
    {
        $nested = Asn1::null();
        for ($i = 0; $i < 20; $i++) {
            $nested = Asn1::sequence($nested);
        }
        $queue = $this->queueReading([(new LdapEncoder())->encode(Asn1::sequence(
            Asn1::integer(1),
            $nested,
        ))]);

        try {
            $read($queue);
            self::fail('The deeply nested request should have been refused.');
        } catch (ProtocolException $e) {
            self::assertInstanceOf(
                PduDepthException::class,
                $e->getPrevious(),
            );
        }
    }

    public function test_it_should_decode_a_request_within_the_max_receive_size(): void
    {
        $queue = $this->queueReading(
            [self::encodedDelete(5)],
            new RequestLimits(
                authorization: $this->authorization,
                maxSize: 5_242_880,
            ),
        );

        self::assertSame(
            5,
            $queue->getMessage()->getMessageId(),
        );
    }

    public function test_it_should_refuse_a_request_past_the_anonymous_size_until_the_session_binds(): void
    {
        $queue = $this->makeQueueWithAnonymousSize(self::encodedSearchPastTheAnonymousSize());

        try {
            $queue->getMessage();
            self::fail('The request should have been refused before the session bound.');
        } catch (RequestSizeExceededException $e) {
            self::assertInstanceOf(
                PduLengthException::class,
                $e->getPrevious(),
            );
        }
        $this->authorization->setToken(new BindToken(AuthzId::fromDn(new Dn('cn=user,dc=foo,dc=bar'))));

        self::assertSame(
            5,
            $queue->getMessage()->getMessageId(),
        );
    }

    public function test_it_should_refuse_a_request_past_the_anonymous_size_once_the_bind_is_reset(): void
    {
        $queue = $this->makeQueueWithAnonymousSize(str_repeat(
            self::encodedSearchPastTheAnonymousSize(),
            2,
        ));
        $this->authorization->setToken(new BindToken(AuthzId::fromDn(new Dn('cn=user,dc=foo,dc=bar'))));
        $queue->getMessage();
        $this->authorization->setToken(new AnonToken());

        $this->expectException(RequestSizeExceededException::class);

        $queue->getMessage();
    }

    public function test_it_applies_interceptors_to_a_sent_message(): void
    {
        $this->mockEncoder
            ->method('encode')
            ->willReturn('foo');
        $this->mockSocket
            ->expects($this->once())
            ->method('write');

        $queue = new ServerQueue(
            $this->mockSocket,
            $this->messageDecoder,
            $this->arrival(),
            $this->mockEncoder,
            interceptors: [new RecordingInterceptor(new CallLog(), '1.2.3.4')],
        );

        $message = new LdapMessageResponse(
            1,
            new DeleteResponse(0),
        );
        $queue->sendMessage($message);

        self::assertTrue($message->controls()->has('1.2.3.4'));
    }

    /**
     * @param Closure(list<LdapMessageResponse>): iterable<LdapMessageResponse> $handOver
     */
    #[DataProvider('handedOverProvider')]
    public function test_it_applies_interceptors_to_each_message(Closure $handOver): void
    {
        $this->mockEncoder
            ->method('encode')
            ->willReturn('foo');

        $queue = new ServerQueue(
            $this->mockSocket,
            $this->messageDecoder,
            $this->arrival(),
            $this->mockEncoder,
            interceptors: [new RecordingInterceptor(new CallLog(), '1.2.3.4')],
        );

        $messages = [
            new LdapMessageResponse(1, new DeleteResponse(0)),
            new LdapMessageResponse(2, new DeleteResponse(0)),
        ];
        $queue->sendMessages($handOver($messages));

        foreach ($messages as $message) {
            self::assertTrue($message->controls()->has('1.2.3.4'));
        }
    }

    /**
     * @return array<string, array{Closure(list<LdapMessageResponse>): iterable<LdapMessageResponse>}>
     */
    public static function handedOverProvider(): array
    {
        return [
            'as a batch' => [static fn(array $messages): array => $messages],
            'as a stream' => [static function (array $messages): Generator {
                yield from $messages;
            }],
        ];
    }

    /**
     * @param Closure(list<LdapMessageResponse>): iterable<LdapMessageResponse> $handOver
     */
    #[DataProvider('handedOverProvider')]
    public function test_large_messages_are_written_whole_and_in_order(Closure $handOver): void
    {
        $written = '';
        $this->mockSocket
            ->method('write')
            ->willReturnCallback(function (string $bytes) use (&$written) {
                $written .= $bytes;

                return $this->mockSocket;
            });
        $messages = $this->batchOfThree(diagnostic: $this->bytes(40_000));
        $encoder = new LdapEncoder();
        $expected = '';
        foreach ($messages as $message) {
            $expected .= $encoder->encode($message->toAsn1());
        }

        $this->queueFor($this->mockSocket)->sendMessages($handOver($messages));

        self::assertSame(
            $expected,
            $written,
        );
    }

    public function test_it_runs_interceptors_in_order(): void
    {
        $this->mockEncoder
            ->method('encode')
            ->willReturn('foo');

        $log = new CallLog();
        $queue = new ServerQueue(
            $this->mockSocket,
            $this->messageDecoder,
            $this->arrival(),
            $this->mockEncoder,
            interceptors: [
                new RecordingInterceptor($log, 'a'),
                new RecordingInterceptor($log, 'b'),
            ],
        );

        $queue->sendMessage(new LdapMessageResponse(
            1,
            new DeleteResponse(0),
        ));

        self::assertSame(
            ['a', 'b'],
            $log->entries,
        );
    }

    public function test_it_encodes_a_search_result_entry_identically_to_the_generic_path(): void
    {
        $message = new LdapMessageResponse(
            2,
            new SearchResultEntry(new Entry(
                'cn=foo,dc=example,dc=com',
                new Attribute('cn', 'foo'),
                new Attribute('objectClass', 'top', 'person'),
                new Attribute('sn', 'Foo'),
                new Attribute('userCertificate;binary', "\x00\x01\x02"),
                new Attribute('emptyAttribute'),
            )),
        );

        self::assertSame(
            (new LdapEncoder())->encode($message->toAsn1()),
            $this->captureSentBytes($message),
        );
    }

    public function test_it_encodes_a_search_result_entry_with_controls_identically(): void
    {
        $message = new LdapMessageResponse(
            3,
            new SearchResultEntry(new Entry(
                'cn=bar,dc=example,dc=com',
                new Attribute('cn', 'bar'),
            )),
            new Control('1.2.3.4'),
        );

        self::assertSame(
            (new LdapEncoder())->encode($message->toAsn1()),
            $this->captureSentBytes($message),
        );
    }

    public function test_it_encodes_a_sync_entry_with_a_state_control_identically(): void
    {
        $message = new LdapMessageResponse(
            4,
            new SearchResultEntry(new Entry(
                'cn=synced,dc=example,dc=com',
                new Attribute('cn', 'synced'),
                new Attribute('objectClass', 'top', 'person'),
            )),
            new SyncStateControl(
                SyncStateControl::STATE_ADD,
                str_repeat("\x11", 16),
            ),
        );

        self::assertSame(
            (new LdapEncoder())->encode($message->toAsn1()),
            $this->captureSentBytes($message),
        );
    }

    /**
     * @return list<LdapMessageResponse>
     */
    private function batchOfThree(string $diagnostic = ''): array
    {
        return array_map(
            static fn(int $id): LdapMessageResponse => new LdapMessageResponse(
                $id,
                new DeleteResponse(
                    0,
                    diagnosticMessage: $diagnostic,
                ),
            ),
            [1, 2, 3],
        );
    }

    private function bytes(int $length): string
    {
        return str_repeat(
            'f',
            $length,
        );
    }

    /**
     * Sends the message through a real-encoder queue and returns the bytes written to the socket.
     */
    private function captureSentBytes(LdapMessageResponse $message): string
    {
        $written = '';
        $socket = $this->createMock(Socket::class);
        $socket->method('write')->willReturnCallback(function (string $data) use (&$written, $socket): Socket {
            $written .= $data;

            return $socket;
        });

        $this->queueFor($socket)->sendMessage($message);

        return $written;
    }

    /**
     * Sends a response whose write fails, by default as a stalled socket, allowing that one write and no other.
     */
    private function failWrite(
        ConnectionException $failure = new WriteTimeoutException('The write operation timed out after 30 seconds.'),
    ): ConnectionException {
        $this->mockEncoder
            ->method('encode')
            ->willReturn('foo');
        $this->mockSocket
            ->expects(self::once())
            ->method('write')
            ->willThrowException($failure);

        try {
            $this->subject->sendMessage(new LdapMessageResponse(
                1,
                new DeleteResponse(0),
            ));
        } catch (ConnectionException) {
        }

        return $failure;
    }

    /**
     * Reads the next waiting request ahead of the dispatcher and buffers it, as a stream does.
     */
    private function readAheadAndBuffer(ServerQueue $queue): void
    {
        $message = $queue->readWaitingRequest();

        if ($message !== null) {
            $queue->bufferReadAhead($message);
        }
    }

    /**
     * A queue over the socket with a real encoder, under the given limits or none.
     */
    private function queueFor(
        Socket $socket,
        ?RequestLimits $limits = null,
        int $heldSize = 0,
        ProcessHeap $heap = new UnchangingProcessHeap(),
        MetricsFlushInterface $metrics = new NoMetricsFlush(),
    ): ServerQueue {
        return new ServerQueue(
            $socket,
            $this->messageDecoder,
            $this->arrival(
                $limits,
                $heldSize,
                $metrics,
            ),
            new LdapEncoder(),
            decodeAllocation: new DecodeAllocation($heap),
        );
    }

    /**
     * @param list<string> $chunks
     */
    private function queueLogging(
        CallLog $log,
        array $chunks,
    ): ServerQueue {
        $socket = $this->createMock(Socket::class);
        $socket
            ->method('read')
            ->willReturnCallback(static function () use ($log, &$chunks): string|false {
                $log->record('read');

                return array_shift($chunks) ?? false;
            });
        $socket
            ->method('encrypt')
            ->willReturnCallback(static function () use ($log, $socket): Socket {
                $log->record('handshake');

                return $socket;
            });
        $storageConnection = $this->createMock(ConnectionLeaseInterface::class);
        $storageConnection
            ->method('release')
            ->willReturnCallback(static fn() => $log->record('release'));

        return new ServerQueue(
            $socket,
            $this->messageDecoder,
            $this->arrival(),
            new LdapEncoder(),
            storageConnection: $storageConnection,
        );
    }

    /**
     * What a request with a 4,072-byte value is held at once the heap shows its decode allocated the bytes.
     */
    private function heldAfterReading(int $allocated): int
    {
        $queue = $this->queueFor(
            $this->socketHanding([(new LdapEncoder())->encode((new LdapMessageRequest(
                5,
                Operations::search(Filters::equal(
                    'cn',
                    substr(
                        str_repeat(
                            'AbCdEfGh',
                            510,
                        ),
                        0,
                        4_072,
                    ),
                ))->base('dc=foo,dc=bar'),
            ))->toAsn1())]),
            heldSize: 100_000,
            heap: new ScriptedProcessHeap([
                0,
                $allocated,
                0,
                0,
            ]),
        );
        $message = $queue->getMessage();

        return $this->budget->held();
    }

    /**
     * The arrival of requests under the given limits or none, holding them against the test's budget.
     */
    private function arrival(
        ?RequestLimits $limits = null,
        int $heldSize = 0,
        MetricsFlushInterface $metrics = new NoMetricsFlush(),
    ): RequestArrival {
        return new RequestArrival(
            $limits ?? $this->limits,
            new HeldRequests(
                $this->budget,
                $heldSize,
                new IdentityShare(
                    $this->authorization,
                    $heldSize,
                ),
            ),
            $metrics,
        );
    }

    /**
     * A queue whose socket hands out the chunks in turn and then nothing.
     *
     * @param list<string|Throwable> $chunks
     * @param list<float|null> $timeouts
     */
    private function queueReading(
        array $chunks,
        ?RequestLimits $limits = null,
        array &$timeouts = [],
        int $heldSize = 0,
    ): ServerQueue {
        return $this->queueFor(
            $this->socketHanding(
                $chunks,
                $timeouts,
            ),
            $limits,
            $heldSize,
        );
    }

    /**
     * A socket that hands out the chunks in turn, throwing any exception among them, and records each read's timeout.
     *
     * @param list<string|Throwable> $chunks
     * @param list<float|null> $timeouts
     */
    private function socketHanding(
        array $chunks,
        array &$timeouts = [],
    ): Socket&MockObject {
        $socket = $this->createMock(Socket::class);
        $socket->method('read')
            ->willReturnCallback(function (?float $timeout) use (&$chunks, &$timeouts): string|false {
                $timeouts[] = $timeout;
                $chunk = array_shift($chunks) ?? false;
                if ($chunk instanceof Throwable) {
                    throw $chunk;
                }

                return $chunk;
            });
        $socket->method('readAvailable')
            ->willReturnCallback(static fn(): string => (string) $socket->read());

        return $socket;
    }

    private function withReadTimeout(int $seconds): RequestLimits
    {
        return new RequestLimits(
            $this->authorization,
            readTimeout: $seconds,
        );
    }

    private static function encoded(LdapMessageRequest ...$messages): string
    {
        $encoder = new LdapEncoder();

        return implode(
            '',
            array_map(
                static fn(LdapMessageRequest $message): string => $encoder->encode($message->toAsn1()),
                $messages,
            ),
        );
    }

    private static function encodedDelete(int $messageId): string
    {
        return self::encoded(new LdapMessageRequest(
            $messageId,
            Operations::delete('cn=foo,dc=foo,dc=bar'),
        ));
    }

    /**
     * What a delete request's declared bytes reserve on arrival, counted twice before its kind and elements are known.
     */
    private static function admissionOfEncodedDelete(): int
    {
        return HeldRequests::estimate(
            2 * strlen(self::encodedDelete(2)),
            2,
        );
    }

    /**
     * The first bytes of a delete request that never finishes arriving.
     */
    private static function partOfEncodedDelete(int $bytes): string
    {
        return substr(
            self::encodedDelete(2),
            0,
            $bytes,
        );
    }

    /**
     * The bytes cut into chunks of the given lengths, then whatever is left.
     *
     * @return list<string>
     */
    private static function chunksOf(
        string $bytes,
        int ...$lengths,
    ): array {
        $chunks = [];
        foreach ($lengths as $length) {
            $chunks[] = substr(
                $bytes,
                0,
                $length,
            );
            $bytes = substr(
                $bytes,
                $length,
            );
        }
        $chunks[] = $bytes;

        return $chunks;
    }

    private function makeQueueWithAnonymousSize(string $bytes): ServerQueue
    {
        return $this->queueReading(
            [$bytes],
            new RequestLimits(
                authorization: $this->authorization,
                maxSize: 2_621_440,
                maxAnonymousSize: 262_144,
            ),
        );
    }

    /**
     * A search a little over the 256 KiB a session without a bind may send.
     */
    private static function encodedSearchPastTheAnonymousSize(): string
    {
        return (new LdapEncoder())->encode((new LdapMessageRequest(
            5,
            Operations::search(Filters::equal(
                'cn',
                str_repeat(
                    'a',
                    300_000,
                ),
            ))->base('dc=foo,dc=bar'),
        ))->toAsn1());
    }

    /**
     * A modify a little over the 64 KiB read-ahead may buffer.
     */
    private static function encodedRequestPastTheReadAheadBytes(): string
    {
        return (new LdapEncoder())->encode((new LdapMessageRequest(
            5,
            Operations::modify(
                'cn=foo,dc=foo,dc=bar',
                Change::replace(
                    'description',
                    str_repeat(
                        'x',
                        70_000,
                    ),
                ),
            ),
        ))->toAsn1());
    }

    /**
     * A request holding three elements in its main decode and seven in its controls.
     */
    private static function encodedSortRequest(): string
    {
        return (new LdapEncoder())->encode((new LdapMessageRequest(
            5,
            Operations::search(Filters::present('cn'))->base('dc=foo,dc=bar'),
            new SortingControl(
                new SortKey('cn'),
                new SortKey('sn'),
            ),
        ))->toAsn1());
    }
}
