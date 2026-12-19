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

use FreeDSx\Ldap\Operation\Request\CancelRequest;
use FreeDSx\Ldap\Protocol\DecodeFailureResponder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Response\OutOfSequenceResponder;
use FreeDSx\Ldap\Protocol\Queue\Response\QueueWriterConfig;
use FreeDSx\Ldap\Protocol\Queue\Response\SignalPoller;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class SignalPollerTest extends TestCase
{
    private ServerQueue&MockObject $queue;

    private SignalPoller $subject;

    protected function setUp(): void
    {
        $this->queue = $this->createMock(ServerQueue::class);
        $this->subject = new SignalPoller(
            new DecodeFailureResponder(
                $this->queue,
                new ServerAuthorization(TestServerOptions::defaults()),
            ),
            new OutOfSequenceResponder(
                $this->queue,
                new ServerAuthorization(TestServerOptions::defaults()),
            ),
        );
    }

    public function test_a_persistent_stream_polls_for_waiting_requests_rather_than_reading_past_the_buffer(): void
    {
        $this->queue
            ->expects(self::never())
            ->method('readWaitingRequest');
        $this->queue
            ->expects(self::once())
            ->method('pollMessage')
            ->willReturn(null);

        self::assertNull($this->subject->poll(
            new QueueWriterConfig(
                signalInterval: 1,
                persistent: true,
            ),
            2,
        ));
    }

    public function test_a_finite_stream_reads_past_the_buffer_rather_than_polling_for_waiting_requests(): void
    {
        $this->queue
            ->expects(self::never())
            ->method('pollMessage');
        $this->queue
            ->expects(self::once())
            ->method('readWaitingRequest')
            ->willReturn(null);

        self::assertNull($this->subject->poll(
            QueueWriterConfig::polled(),
            2,
        ));
    }

    public function test_a_cancel_for_the_stream_is_returned(): void
    {
        $cancel = new LdapMessageRequest(
            3,
            new CancelRequest(2),
        );
        $this->queue
            ->method('readWaitingRequest')
            ->willReturn($cancel);

        self::assertSame(
            $cancel,
            $this->subject->poll(
                QueueWriterConfig::polled(),
                2,
            ),
        );
    }
}
