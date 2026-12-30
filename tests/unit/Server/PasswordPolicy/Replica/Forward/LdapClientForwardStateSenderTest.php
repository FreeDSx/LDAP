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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy\Replica\Forward;

use FreeDSx\Ldap\Exception\ConnectionException;
use FreeDSx\Ldap\Exception\ForwardStateException;
use FreeDSx\Ldap\Exception\ForwardStateRejectedException;
use FreeDSx\Ldap\Exception\NoticeOfDisconnectException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Request\ForwardPasswordPolicyStateRequest;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ReplicaId;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\Forward\LdapClientForwardStateSender;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\PrimaryPosition;
use FreeDSx\Ldap\Sync\Consumer\PrimaryConnectionFactory;
use FreeDSx\Ldap\Sync\Provider\Cookie\SyncCookie;
use PDOException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

use function array_shift;

final class LdapClientForwardStateSenderTest extends TestCase
{
    private const UUID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

    private PrimaryConnectionFactory&MockObject $connections;

    private LdapClient&MockObject $client;

    private LdapClientForwardStateSender $subject;

    protected function setUp(): void
    {
        $this->client = $this->createMock(LdapClient::class);
        $this->connections = $this->createMock(PrimaryConnectionFactory::class);
        $this->subject = new LdapClientForwardStateSender($this->connections);
    }

    public function test_a_disconnected_session_is_bound_again_by_the_next_forward(): void
    {
        $this->connections
            ->method('makeClient')
            ->willReturn($this->client);
        $this->connections
            ->expects(self::exactly(2))
            ->method('connect')
            ->with($this->client);
        $this->client
            ->expects(self::once())
            ->method('close');
        $this->answering(
            ResultCode::SUCCESS,
            ResultCode::SUCCESS,
        );

        $this->subject->send($this->request());
        $this->subject->disconnect();
        $this->subject->send($this->request());
    }

    public function test_a_database_failure_while_connecting_is_a_failed_forward(): void
    {
        $this->connections
            ->method('makeClient')
            ->willReturn($this->client);
        $this->connections
            ->method('connect')
            ->willThrowException(new class ('The disk is full.') extends PDOException {
                /**
                 * @var string
                 */
                protected $code = 'HY000';
            });
        $this->client
            ->expects(self::once())
            ->method('close');

        $this->expectException(ForwardStateException::class);

        $this->subject->send($this->request());
    }

    public function test_a_close_reaches_a_session_that_is_still_connecting(): void
    {
        $this->connections
            ->method('makeClient')
            ->willReturn($this->client);
        $this->connections
            ->method('connect')
            ->willReturnCallback(function (): never {
                $this->subject->close();

                throw new ConnectionException('The connection was closed.');
            });
        $this->client
            ->expects(self::once())
            ->method('close');

        $this->expectException(ForwardStateException::class);

        $this->subject->send($this->request());
    }

    public function test_a_closed_session_is_never_opened_again(): void
    {
        $this->connections
            ->expects(self::never())
            ->method('makeClient');
        $this->subject->close();

        $this->expectException(ForwardStateException::class);

        $this->subject->send($this->request());
    }

    public function test_a_session_the_primary_ended_is_bound_again_by_the_next_forward(): void
    {
        $ended = $this->createMock(LdapClient::class);
        $ended
            ->method('sendAndReceive')
            ->willThrowException(new NoticeOfDisconnectException(
                'The session ended.',
                ResultCode::INVALID_CREDENTIALS,
            ));
        $this->connections
            ->expects(self::exactly(2))
            ->method('makeClient')
            ->willReturn(
                $ended,
                $this->client,
            );
        $this->answering(ResultCode::SUCCESS);

        try {
            $this->subject->send($this->request());
            self::fail('The forward should have failed.');
        } catch (ForwardStateException $e) {
            self::assertNotInstanceOf(
                ForwardStateRejectedException::class,
                $e,
            );
        }
        $this->subject->send($this->request());
    }

    #[DataProvider('refusalProvider')]
    public function test_a_refusal_keeps_the_session(int $resultCode): void
    {
        $this->connections
            ->expects(self::once())
            ->method('makeClient')
            ->willReturn($this->client);
        $this->answering(
            ResultCode::SUCCESS,
            $resultCode,
            ResultCode::SUCCESS,
        );

        $this->subject->send($this->request());
        $this->sendRefused();
        $this->subject->send($this->request());
    }

    /**
     * @return iterable<string, array{int}>
     */
    public static function refusalProvider(): iterable
    {
        yield 'insufficient access rights' => [ResultCode::INSUFFICIENT_ACCESS_RIGHTS];
        yield 'a constraint violation' => [ResultCode::CONSTRAINT_VIOLATION];
        yield 'a protocol error' => [ResultCode::PROTOCOL_ERROR];
    }

    public function test_it_returns_the_position_the_primary_acknowledged_the_forward_at(): void
    {
        $this->connections
            ->method('makeClient')
            ->willReturn($this->client);
        $this->answeringWithValue((new SyncCookie(
            new ReplicaId('primary'),
            7,
            '',
            'generation',
        ))->encode());

        self::assertEquals(
            new PrimaryPosition(
                'primary',
                'generation',
                7,
            ),
            $this->subject->send($this->request()),
        );
    }

    #[DataProvider('unnamedPositionProvider')]
    public function test_an_acknowledgement_naming_no_position_returns_none(?string $value): void
    {
        $this->connections
            ->method('makeClient')
            ->willReturn($this->client);
        $this->answeringWithValue($value);

        self::assertNull($this->subject->send($this->request()));
    }

    /**
     * @return iterable<string, array{?string}>
     */
    public static function unnamedPositionProvider(): iterable
    {
        yield 'no value' => [null];
        yield 'a value that is not a position' => ['not a cookie'];
    }

    private function answeringWithValue(?string $value): void
    {
        $this->client
            ->method('sendAndReceive')
            ->willReturn(new LdapMessageResponse(
                1,
                new ExtendedResponse(
                    new LdapResult(ResultCode::SUCCESS),
                    responseValue: $value,
                ),
            ));
    }

    private function answering(int ...$resultCodes): void
    {
        $this->client
            ->method('sendAndReceive')
            ->willReturnCallback(static function () use (&$resultCodes): LdapMessageResponse {
                $resultCode = array_shift($resultCodes);
                if ($resultCode !== ResultCode::SUCCESS) {
                    throw new OperationException(
                        'Refused.',
                        (int) $resultCode,
                    );
                }

                return new LdapMessageResponse(
                    1,
                    new ExtendedResponse(new LdapResult($resultCode)),
                );
            });
    }

    private function sendRefused(): void
    {
        try {
            $this->subject->send($this->request());
            self::fail('The forward should have been refused.');
        } catch (ForwardStateRejectedException) {
        }
    }

    private function request(): ForwardPasswordPolicyStateRequest
    {
        return new ForwardPasswordPolicyStateRequest(
            self::UUID,
            [],
        );
    }
}
