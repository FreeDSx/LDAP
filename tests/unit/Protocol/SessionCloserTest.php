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
use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\DisconnectSender;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\SessionCloser;
use FreeDSx\Ldap\Protocol\SessionEndPolicy;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Metrics\Observation\ConnectionObservation;
use FreeDSx\Socket\Exception\WriteTimeoutException;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class SessionCloserTest extends TestCase
{
    private ServerQueue&MockObject $mockQueue;

    private SessionCloser $subject;

    protected function setUp(): void
    {
        $this->mockQueue = $this->createMock(ServerQueue::class);
        $this->mockQueue
            ->method('isConnected')
            ->willReturn(true);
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
        );
    }

    public function test_an_unavailable_end_sends_its_notice_and_closes_the_queue(): void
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
            )))
            ->willReturnSelf();
        $this->mockQueue
            ->expects(self::once())
            ->method('close');

        $this->subject->unavailable();
    }

    public function test_a_shutdown_notice_that_fails_still_closes_the_queue(): void
    {
        $this->mockQueue
            ->method('sendMessage')
            ->willThrowException(new WriteTimeoutException('The write operation timed out after 30 seconds.'));
        $this->mockQueue
            ->expects(self::once())
            ->method('close');
        $this->expectException(WriteTimeoutException::class);

        $this->subject->shuttingDown();
    }

    public function test_an_unavailable_notice_that_fails_still_closes_the_queue(): void
    {
        $this->mockQueue
            ->method('sendMessage')
            ->willThrowException(new WriteTimeoutException('The write operation timed out after 30 seconds.'));
        $this->mockQueue
            ->expects(self::once())
            ->method('close');
        $this->expectException(WriteTimeoutException::class);

        $this->subject->unavailable();
    }

    public function test_a_failure_whose_notice_stalls_ends_the_session_as_a_write_timeout(): void
    {
        $this->mockQueue
            ->method('sendMessage')
            ->willThrowException(new WriteTimeoutException('The write operation timed out after 30 seconds.'));

        self::assertSame(
            ConnectionObservation::WriteTimeout,
            $this->subject->failed(new ProtocolException('The PDU is malformed.')),
        );
    }
}
