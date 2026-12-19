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

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\Exception\ResponseAlreadySentException;
use FreeDSx\Ldap\Operation\Request\ModifyDnRequest;
use FreeDSx\Ldap\Operation\Request\SimpleBindRequest;
use FreeDSx\Ldap\Operation\Response\ModifyDnResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\RequestDispatcher;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareHandlerInterface;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Middleware\ThrowingMiddlewareHandler;

use function sprintf;

final class RequestDispatcherTest extends TestCase
{
    private ServerQueue&MockObject $mockQueue;

    /**
     * @var list<LdapMessageResponse>
     */
    private array $sent = [];

    protected function setUp(): void
    {
        $this->mockQueue = $this->createMock(ServerQueue::class);
        $this->mockQueue
            ->method('sendMessage')
            ->willReturnCallback(function (LdapMessageResponse ...$responses): ServerQueue {
                foreach ($responses as $response) {
                    $this->sent[] = $response;
                }

                return $this->mockQueue;
            });
    }

    public function test_a_refusal_is_answered_on_the_request_with_its_code_and_diagnostic(): void
    {
        $this->dispatcherWith(new ThrowingMiddlewareHandler(new OperationException(
            'Authentication required.',
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
        )))->dispatch($this->modifyDnMessage());

        self::assertEquals(
            [new LdapMessageResponse(
                1,
                new ModifyDnResponse(
                    ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                    '',
                    'Authentication required.',
                ),
            )],
            $this->sent,
        );
    }

    public function test_a_refusal_is_answered_with_the_controls_it_carries(): void
    {
        $control = new Control('1.3.6.1.4.1.42.2.27.8.5.1');

        $this->dispatcherWith(new ThrowingMiddlewareHandler(new OperationException(
            'Authentication required.',
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            controls: new ControlBag($control),
        )))->dispatch($this->modifyDnMessage());

        self::assertEquals(
            [$control],
            $this->sent[0]->controls()->toArray(),
        );
    }

    public function test_a_failure_relayed_from_another_server_is_answered_with_its_diagnostic_as_sent(): void
    {
        $this->dispatcherWith(new ThrowingMiddlewareHandler(OperationException::relayed(
            '',
            ResultCode::INVALID_CREDENTIALS,
        )))->dispatch($this->modifyDnMessage());

        self::assertEquals(
            [new LdapMessageResponse(
                1,
                new ModifyDnResponse(
                    ResultCode::INVALID_CREDENTIALS,
                    '',
                    '',
                ),
            )],
            $this->sent,
        );
    }

    public function test_it_does_not_resend_when_a_handler_already_sent_the_response(): void
    {
        $this->dispatcherWith(new ThrowingMiddlewareHandler(new ResponseAlreadySentException()))
            ->dispatch($this->modifyDnMessage());

        self::assertSame(
            [],
            $this->sent,
        );
    }

    public function test_a_failure_it_cannot_answer_is_rethrown(): void
    {
        $this->expectException(ProtocolException::class);

        $this->dispatcherWith(new ThrowingMiddlewareHandler(new ProtocolException('The PDU is malformed.')))
            ->dispatch($this->modifyDnMessage());
    }

    public function test_a_refusal_caused_by_a_storage_outage_logs_the_outage(): void
    {
        $recordingLogger = new RecordingLogger();

        $this->dispatcherWith(
            new ThrowingMiddlewareHandler(new StorageIoException('The connection to the database was lost: gone away')),
            new EventLogger(
                $recordingLogger,
                EventLogPolicy::all(),
            ),
        )->dispatch(new LdapMessageRequest(
            1,
            new SimpleBindRequest(
                'cn=a,dc=bar',
                'secret',
            ),
        ));

        $record = $this->findRecord(
            $recordingLogger,
            ServerEvent::OperationRefused,
        );
        self::assertSame(
            ResultCode::UNAVAILABLE,
            $record['context'][EventContext::RESULT_CODE],
        );
        self::assertSame(
            StorageIoException::class,
            $record['context']['exception_class'],
        );
        self::assertSame(
            'The connection to the database was lost: gone away',
            $record['context']['exception_message'],
        );
    }

    private function dispatcherWith(
        MiddlewareHandlerInterface $pipeline,
        EventLogger $eventLogger = new EventLogger(null),
    ): RequestDispatcher {
        return new RequestDispatcher(
            $this->mockQueue,
            $pipeline,
            $eventLogger,
            new ConnectionContext(),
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

        self::fail(sprintf(
            'No record found for event "%s".',
            $event->value,
        ));
    }
}
