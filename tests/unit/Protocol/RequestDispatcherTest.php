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
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\OperationAuditor;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareHandlerInterface;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Middleware\ThrowingMiddlewareHandler;
use Throwable;

final class RequestDispatcherTest extends TestCase
{
    private ServerQueue&MockObject $mockQueue;

    /**
     * @var list<LdapMessageResponse>
     */
    private array $sent = [];

    private ServerAuthorization $authorization;

    private RecordingLogger $recordingLogger;

    protected function setUp(): void
    {
        $this->authorization = new ServerAuthorization(new AuthSettings());
        $this->recordingLogger = new RecordingLogger();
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

    #[DataProvider('storageOutageProvider')]
    public function test_a_bind_a_storage_outage_failed_is_logged_once_with_the_outage(Throwable $failure): void
    {
        $this->dispatcherWith(new ThrowingMiddlewareHandler($failure))
            ->dispatch(new LdapMessageRequest(
                1,
                new SimpleBindRequest(
                    'cn=a,dc=bar',
                    'secret',
                ),
            ));

        self::assertSame(
            [ServerEvent::OperationFailed->value],
            $this->recordingLogger->events(),
        );

        $context = $this->recordingLogger->records[0]['context'];
        self::assertSame(
            [
                ResultCode::UNAVAILABLE,
                StorageIoException::class,
                'The connection to the database was lost: gone away',
            ],
            [
                $context[EventContext::RESULT_CODE],
                $context[EventContext::EXCEPTION_CLASS],
                $context[EventContext::EXCEPTION_MESSAGE],
            ],
        );
    }

    /**
     * @return iterable<string, array{Throwable}>
     */
    public static function storageOutageProvider(): iterable
    {
        $outage = new StorageIoException('The connection to the database was lost: gone away');

        yield 'before a response was sent' => [$outage];
        yield 'after a later round was answered' => [
            new ResponseAlreadySentException(
                'The backend storage is currently unavailable.',
                ResultCode::UNAVAILABLE,
                $outage,
            ),
        ];
    }

    public function test_a_failure_of_the_server_is_logged_against_who_is_bound(): void
    {
        $this->authorization->setToken(BindToken::fromDn('cn=alice,dc=bar'));

        $this->dispatcherWith(new ThrowingMiddlewareHandler(new StorageIoException('Gone away.')))
            ->dispatch($this->modifyDnMessage());

        self::assertSame(
            [[
                EventContext::USERNAME => 'cn=alice,dc=bar',
                EventContext::DN => 'cn=alice,dc=bar',
            ]],
            $this->recordingLogger->valuesOf(
                ServerEvent::OperationFailed,
                EventContext::SUBJECT,
            ),
        );
    }

    private function dispatcherWith(MiddlewareHandlerInterface $pipeline): RequestDispatcher
    {
        return new RequestDispatcher(
            $this->mockQueue,
            $pipeline,
            $this->authorization,
            new OperationAuditor(new EventLogger(
                $this->recordingLogger,
                EventLogPolicy::all(),
            )),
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
}
