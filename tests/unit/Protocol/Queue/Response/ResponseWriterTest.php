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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\ConnectionException;
use FreeDSx\Ldap\Operation\Request\AbandonRequest;
use FreeDSx\Ldap\Operation\Request\CancelRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Protocol\DecodeFailureResponder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\Response\Cancellation;
use FreeDSx\Ldap\Protocol\Queue\Response\OutOfSequenceResponder;
use FreeDSx\Ldap\Protocol\Queue\Response\QueueWriterConfig;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseWriter;
use FreeDSx\Ldap\Protocol\Queue\Response\SignalPoller;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Server\Operation\OperationOutcomeResult;
use Generator;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class ResponseWriterTest extends TestCase
{
    private ServerQueue&MockObject $queue;

    private Cancellation $cancellation;

    private LdapMessageRequest $cancel;

    private ResponseWriter $subject;

    protected function setUp(): void
    {
        $this->queue = $this->createMock(ServerQueue::class);
        $this->cancellation = new Cancellation();
        $this->cancel = new LdapMessageRequest(
            3,
            new CancelRequest(2),
        );

        $this->subject = new ResponseWriter(
            $this->queue,
            new SignalPoller(
                new DecodeFailureResponder(
                    $this->queue,
                    new ServerAuthorization(TestServerOptions::defaults()),
                ),
                new OutOfSequenceResponder(
                    $this->queue,
                    new ServerAuthorization(TestServerOptions::defaults()),
                ),
            ),
        );
    }

    public function test_a_persistent_stream_stops_polling_once_the_producer_has_a_signal(): void
    {
        $this->queue
            ->expects(self::once())
            ->method('pollMessage')
            ->willReturn($this->cancel);

        $this->subject->write(
            $this->stream(
                count: 3,
                observes: false,
                persistent: true,
            ),
            2,
        );
    }

    public function test_it_stops_polling_once_the_producer_has_a_signal(): void
    {
        $this->queue
            ->expects(self::once())
            ->method('readWaitingRequest')
            ->willReturn($this->cancel);

        $this->subject->write(
            $this->stream(
                count: 3,
                observes: false,
            ),
            2,
        );
    }

    public function test_a_cancel_the_stream_ended_without_looking_at_is_left_for_the_dispatcher(): void
    {
        $this->queue
            ->method('readWaitingRequest')
            ->willReturn($this->cancel);
        $this->queue
            ->expects(self::once())
            ->method('buffer')
            ->with($this->cancel);

        $this->subject->write(
            $this->stream(
                count: 1,
                observes: false,
            ),
            2,
        );
    }

    public function test_a_cancel_the_producer_looked_at_is_not_left_for_the_dispatcher(): void
    {
        $this->queue
            ->method('readWaitingRequest')
            ->willReturn($this->cancel);
        $this->queue
            ->expects(self::never())
            ->method('buffer');

        $this->subject->write(
            $this->stream(
                count: 3,
                observes: true,
            ),
            2,
        );
    }

    public function test_a_cancel_is_left_for_the_dispatcher_when_the_stream_fails_before_looking_at_it(): void
    {
        $this->queue
            ->method('readWaitingRequest')
            ->willReturn($this->cancel);
        $this->queue
            ->expects(self::once())
            ->method('buffer')
            ->with($this->cancel);

        $this->expectException(RuntimeException::class);

        $this->subject->write(
            ResponseStream::streaming(
                $this->failingAfterOneMessage(),
                static fn(): OperationOutcomeResult => OperationOutcomeResult::succeeded(),
                new QueueWriterConfig(signalInterval: 1),
                $this->cancellation,
            ),
            2,
        );
    }

    public function test_the_messages_collected_before_a_producer_fails_are_sent_before_the_failure_surfaces(): void
    {
        $sent = [];
        $this->queue
            ->method('sendMessages')
            ->willReturnCallback(function (iterable $messages) use (&$sent): ServerQueue {
                $sent[] = count([...$messages]);

                return $this->queue;
            });

        try {
            $this->subject->write(
                $this->failingStream(chunkSize: 3),
                2,
            );
            self::fail('The producer failure was not passed on.');
        } catch (RuntimeException) {
        }

        self::assertSame(
            [1],
            $sent,
        );
    }

    public function test_a_failed_send_is_not_repeated(): void
    {
        $this->queue
            ->expects(self::once())
            ->method('sendMessages')
            ->willThrowException(new ConnectionException('The connection was closed.'));

        $this->expectException(ConnectionException::class);

        $this->subject->write(
            $this->failingStream(chunkSize: 1),
            2,
        );
    }

    public function test_nothing_collected_is_sent_once_a_write_on_the_connection_has_failed(): void
    {
        $this->queue
            ->method('hasFailedWrite')
            ->willReturn(true);
        $this->queue
            ->expects(self::never())
            ->method('sendMessages');

        $this->expectException(RuntimeException::class);

        $this->subject->write(
            $this->failingStream(chunkSize: 3),
            2,
        );
    }

    public function test_a_polled_stream_arms_its_token_so_a_read_can_poll_for_itself(): void
    {
        $this->subject->write(
            $this->stream(
                count: 1,
                observes: false,
            ),
            2,
        );

        self::assertNotSame(
            INF,
            $this->cancellation->dueAt(),
        );
    }

    public function test_a_stream_that_only_flushes_leaves_its_token_unarmed(): void
    {
        $this->subject->write(
            ResponseStream::streaming(
                $this->messages(
                    1,
                    false,
                ),
                static fn(): OperationOutcomeResult => OperationOutcomeResult::succeeded(),
                new QueueWriterConfig(flushPerMessage: true),
                $this->cancellation,
            ),
            2,
        );

        self::assertSame(
            INF,
            $this->cancellation->dueAt(),
        );
    }

    public function test_the_writer_stops_polling_once_the_read_has_found_a_signal_itself(): void
    {
        $this->queue
            ->expects(self::once())
            ->method('readWaitingRequest')
            ->willReturn(null);

        $this->subject->write(
            $this->offeringMidStream(
                new CancelRequest(2),
                fails: false,
                config: new QueueWriterConfig(signalInterval: 1),
            ),
            2,
        );
    }

    public function test_nothing_held_or_produced_is_sent_once_an_abandon_is_offered(): void
    {
        $this->queue
            ->expects(self::never())
            ->method('sendMessages');

        $this->subject->write(
            $this->offeringMidStream(
                new AbandonRequest(2),
                fails: false,
            ),
            2,
        );
    }

    public function test_nothing_held_is_sent_after_an_abandon_when_the_producer_then_fails(): void
    {
        $this->queue
            ->expects(self::never())
            ->method('sendMessages');

        $this->expectException(RuntimeException::class);

        $this->subject->write(
            $this->offeringMidStream(
                new AbandonRequest(2),
                fails: true,
            ),
            2,
        );
    }

    public function test_the_messages_held_and_produced_after_a_cancel_are_still_sent(): void
    {
        $sent = [];
        $this->queue
            ->method('sendMessages')
            ->willReturnCallback(function (iterable $messages) use (&$sent): ServerQueue {
                $sent[] = count([...$messages]);

                return $this->queue;
            });

        $this->subject->write(
            $this->offeringMidStream(
                new CancelRequest(2),
                fails: false,
            ),
            2,
        );

        self::assertSame(
            [3],
            $sent,
        );
    }

    /**
     * A stream whose read finds a signal between its first and second message, as a read polling for itself does.
     */
    private function offeringMidStream(
        RequestInterface $signal,
        bool $fails,
        QueueWriterConfig $config = new QueueWriterConfig(signalInterval: QueueWriterConfig::POLL_INTERVAL),
    ): ResponseStream {
        $messages = function () use ($signal, $fails): Generator {
            yield new LdapMessageResponse(
                2,
                new SearchResultEntry(Entry::create('cn=1,dc=foo,dc=bar')),
            );
            $this->cancellation->offer(new LdapMessageRequest(
                3,
                $signal,
            ));

            if ($fails) {
                throw new RuntimeException('The storage could not be read.');
            }

            yield new LdapMessageResponse(
                2,
                new SearchResultEntry(Entry::create('cn=2,dc=foo,dc=bar')),
            );
            yield new LdapMessageResponse(
                2,
                new SearchResultEntry(Entry::create('cn=3,dc=foo,dc=bar')),
            );
        };

        return ResponseStream::streaming(
            $messages(),
            static fn(): OperationOutcomeResult => OperationOutcomeResult::succeeded(),
            $config,
            $this->cancellation,
        );
    }

    private function failingStream(int $chunkSize): ResponseStream
    {
        return ResponseStream::streaming(
            $this->failingAfterOneMessage(),
            static fn(): OperationOutcomeResult => OperationOutcomeResult::succeeded(),
            new QueueWriterConfig(signalInterval: $chunkSize),
            $this->cancellation,
        );
    }

    private function stream(
        int $count,
        bool $observes,
        bool $persistent = false,
    ): ResponseStream {
        return ResponseStream::streaming(
            $this->messages(
                $count,
                $observes,
            ),
            static fn(): OperationOutcomeResult => OperationOutcomeResult::succeeded(),
            new QueueWriterConfig(
                signalInterval: 1,
                persistent: $persistent,
            ),
            $this->cancellation,
        );
    }

    /**
     * @return Generator<LdapMessageResponse>
     */
    private function messages(
        int $count,
        bool $observes,
    ): Generator {
        for ($i = 1; $i <= $count; $i++) {
            yield new LdapMessageResponse(
                2,
                new SearchResultEntry(Entry::create("cn=$i,dc=foo,dc=bar")),
            );

            if ($observes && $this->cancellation->isSignalled()) {
                return;
            }
        }
    }

    /**
     * @return Generator<LdapMessageResponse>
     */
    private function failingAfterOneMessage(): Generator
    {
        yield new LdapMessageResponse(
            2,
            new SearchResultEntry(Entry::create('cn=1,dc=foo,dc=bar')),
        );

        throw new RuntimeException('The storage could not be read.');
    }
}
