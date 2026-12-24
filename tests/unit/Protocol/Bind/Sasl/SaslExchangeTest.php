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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\Bind\Sasl;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\MessageDecodeException;
use FreeDSx\Ldap\Exception\RequestRefusedException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\Exception\SaslNegotiationAbortedException;
use FreeDSx\Ldap\Exception\ResponseAlreadySentException;
use FreeDSx\Ldap\Exception\RequestValidationException;
use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Request\AbandonRequest;
use FreeDSx\Ldap\Operation\Request\CancelRequest;
use FreeDSx\Ldap\Operation\Request\DeleteRequest;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Request\SaslBindRequest;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Request\SimpleBindRequest;
use FreeDSx\Ldap\Operation\Request\UnbindRequest;
use FreeDSx\Ldap\Operation\Response\BindResponse;
use FreeDSx\Ldap\Operation\Response\DeleteResponse;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Protocol\Bind\Sasl\OptionsBuilder\MechanismOptionsBuilderFactory;
use FreeDSx\Ldap\Protocol\Bind\Sasl\SaslExchange;
use FreeDSx\Ldap\Protocol\Bind\Sasl\SaslExchangeInput;
use FreeDSx\Ldap\Protocol\Bind\Sasl\Scram\ScramCredentialChooser;
use FreeDSx\Ldap\Protocol\DecodeFailureResponder;
use FreeDSx\Ldap\Protocol\Factory\ResponseFactory;
use FreeDSx\Ldap\Server\Middleware\Control\CriticalControlValidator;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyContext;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Auth\SaslIdentity;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageBusyException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Sasl\Challenge\ChallengeInterface;
use FreeDSx\Sasl\Mechanism\CramMD5Mechanism;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\SaslContext;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Throwable;

final class SaslExchangeTest extends TestCase
{
    use ServerContainerTrait;

    /**
     * Using PLAIN so that the real MechanismOptionsBuilderFactory can produce a
     * PlainMechanismOptionsBuilder. The mock challenge ignores the options, so the
     * specific mechanism does not affect the exchange-loop behavior under test.
     */
    private const MECH = 'PLAIN';

    private SaslExchange $subject;

    private ServerQueue&MockObject $mockQueue;

    private ChallengeInterface&MockObject $mockChallenge;

    private PasswordPolicyContext $policyContext;

    protected function setUp(): void
    {
        $this->mockQueue = $this->createMock(ServerQueue::class);
        $this->mockChallenge = $this->createMock(ChallengeInterface::class);

        $this->policyContext = new PasswordPolicyContext();
        $this->subject = $this->makeSubject($this->createMock(PasswordAuthenticatableInterface::class));
    }

    public function test_it_breaks_immediately_on_invalid_proof(): void
    {
        // Context is complete but not authenticated (e.g. SCRAM e=invalid-proof).
        // The loop must break without sending SASL_BIND_IN_PROGRESS.
        $this->mockChallenge
            ->expects(self::once())
            ->method('challenge')
            ->willReturn($this->makeContext(
                isComplete: true,
                isAuthenticated: false,
                response: 'e=invalid-proof',
            ));

        $this->mockQueue
            ->expects(self::never())
            ->method('sendMessage');

        $result = $this->subject->run($this->makeInput());

        self::assertFalse($result->getContext()->isAuthenticated());
    }

    public function test_it_breaks_on_stale_context_response(): void
    {
        // CRAM-MD5 pattern: after validation the mechanism leaves the old server-challenge
        // as the response instead of clearing it. The stale-response guard detects this and
        // breaks without sending a spurious second round.
        $this->mockChallenge
            ->expects(self::exactly(2))
            ->method('challenge')
            ->willReturnOnConsecutiveCalls(
                $this->makeContext(isComplete: false, response: 'server-challenge'),
                $this->makeContext(isComplete: true, response: 'server-challenge'), // stale
            );

        $this->mockQueue
            ->expects(self::once())
            ->method('sendMessage'); // only the first SASL_BIND_IN_PROGRESS

        $this->mockQueue
            ->expects(self::once())
            ->method('getMessage')
            ->willReturn(new LdapMessageRequest(2, new SaslBindRequest(self::MECH, "authzid\0alice\0secret")));

        $result = $this->subject->run($this->makeInput());

        self::assertTrue($result->getContext()->isAuthenticated());
        self::assertSame(
            'alice',
            $result->getUsername(),
        );
    }

    /**
     * RFC 4513 5.2.1.2: server-final data is carried by the success rather than prompting another round.
     */
    public function test_it_completes_on_a_server_final_rather_than_awaiting_an_ack(): void
    {
        $this->mockChallenge
            ->expects(self::exactly(2))
            ->method('challenge')
            ->willReturnOnConsecutiveCalls(
                $this->makeContext(isComplete: false, response: 'server-challenge'),
                $this->makeContext(isComplete: true, response: 'rspauth=xyz'),
            );

        // Only the challenge prompt goes out; the server-final rides on the success the caller sends.
        $this->mockQueue
            ->expects(self::once())
            ->method('sendMessage');

        $this->mockQueue
            ->expects(self::once())
            ->method('getMessage')
            ->willReturn(new LdapMessageRequest(2, new SaslBindRequest(self::MECH, 'client-response')));

        $result = $this->subject->run($this->makeInput());

        self::assertTrue($result->getContext()->isAuthenticated());
        self::assertSame(
            'rspauth=xyz',
            $result->getServerFinal(),
        );
        self::assertSame(
            2,
            $result->getLastMessage()->getMessageId(),
        );
    }

    public function test_it_tracks_username_credentials_from_first_non_null_response(): void
    {
        // Initial credentials are null; username credentials should come from the
        // first non-null response received from the client.
        $this->mockChallenge
            ->method('challenge')
            ->willReturnOnConsecutiveCalls(
                $this->makeContext(isComplete: false, response: 'server-challenge'),
                $this->makeContext(isComplete: true, response: 'server-challenge'), // stale
            );

        $this->mockQueue->method('sendMessage');
        $this->mockQueue
            ->method('getMessage')
            ->willReturn(new LdapMessageRequest(2, new SaslBindRequest(self::MECH, "authzid\0bob\0secret")));

        $result = $this->subject->run($this->makeInput());

        self::assertSame(
            'bob',
            $result->getUsername(),
        );
    }

    public function test_it_preserves_initial_credentials_as_username_credentials(): void
    {
        // When credentials are present in the initial bind (e.g. PLAIN), they are
        // extracted directly without waiting for a client response.
        $this->mockChallenge
            ->expects(self::once())
            ->method('challenge')
            ->willReturn($this->makeContext(isComplete: true, isAuthenticated: true, response: null));

        // isComplete && response==null → responseIsNew = (null !== null) = false → stale break.
        $this->mockQueue->expects(self::never())->method('sendMessage');

        $result = $this->subject->run($this->makeInput(initialCredentials: "authzid\0user\0pass"));

        self::assertSame(
            'user',
            $result->getUsername(),
        );
    }

    /**
     * RFC 4511 4.2.1 names an AuthenticationChoice other than sasl as a way to abandon the negotiation.
     */
    public function test_a_simple_bind_mid_exchange_aborts_the_negotiation(): void
    {
        $simpleBind = new LdapMessageRequest(
            2,
            new SimpleBindRequest('cn=user', 'pass'),
        );

        $this->mockChallenge
            ->method('challenge')
            ->willReturn($this->makeContext(isComplete: false, response: 'server-challenge'));

        // Only the challenge prompt; the aborting bind is answered where it is dispatched, not refused here.
        $this->mockQueue
            ->expects(self::once())
            ->method('sendMessage');

        $this->mockQueue
            ->expects(self::once())
            ->method('getMessage')
            ->willReturn($simpleBind);

        try {
            $this->subject->run($this->makeInput());
            self::fail('The negotiation was not aborted.');
        } catch (SaslNegotiationAbortedException $e) {
            self::assertSame(
                $simpleBind,
                $e->request,
            );
        }
    }

    /**
     * RFC 4511 4.2.1 makes an empty mechanism the abort the server answers itself.
     */
    public function test_an_empty_mechanism_mid_exchange_is_refused_as_an_unsupported_auth_method(): void
    {
        $this->mockChallenge
            ->method('challenge')
            ->willReturn($this->makeContext(isComplete: false, response: 'server-challenge'));

        $this->mockQueue
            ->expects(self::exactly(2))
            ->method('sendMessage'); // SASL_BIND_IN_PROGRESS + the refusal

        $this->mockQueue
            ->expects(self::once())
            ->method('getMessage')
            ->willReturn(new LdapMessageRequest(2, new SaslBindRequest('')));

        self::expectException(ResponseAlreadySentException::class);
        self::expectExceptionCode(ResultCode::AUTH_METHOD_UNSUPPORTED);

        $this->subject->run($this->makeInput());
    }

    /**
     * A different mechanism replaces the negotiation rather than continuing it.
     */
    public function test_a_different_mechanism_mid_exchange_aborts_the_negotiation(): void
    {
        $other = new LdapMessageRequest(
            2,
            new SaslBindRequest('CRAM-MD5'),
        );

        $this->mockChallenge
            ->method('challenge')
            ->willReturn($this->makeContext(isComplete: false, response: 'server-challenge'));

        $this->mockQueue
            ->expects(self::once())
            ->method('sendMessage');

        $this->mockQueue
            ->expects(self::once())
            ->method('getMessage')
            ->willReturn($other);

        try {
            $this->subject->run($this->makeInput());
            self::fail('The negotiation was not aborted.');
        } catch (SaslNegotiationAbortedException $e) {
            self::assertSame(
                $other,
                $e->request,
            );
        }
    }

    public function test_an_unbind_mid_exchange_ends_the_bind_without_a_response(): void
    {
        $unbind = new LdapMessageRequest(
            2,
            new UnbindRequest(),
        );

        $this->mockChallenge
            ->method('challenge')
            ->willReturn($this->makeContext(isComplete: false, response: 'server-challenge'));

        $this->mockQueue
            ->expects(self::once())
            ->method('sendMessage');

        $this->mockQueue
            ->method('getMessage')
            ->willReturn($unbind);

        $this->mockQueue
            ->expects(self::once())
            ->method('requeue')
            ->with($unbind);

        self::expectException(ResponseAlreadySentException::class);

        $this->subject->run($this->makeInput());
    }

    #[DataProvider('otherRequests')]
    public function test_another_request_mid_exchange_is_answered_with_an_operations_error_on_its_own_id(
        RequestInterface $request,
        string $responseClass,
    ): void {
        $sent = [];

        $this->mockChallenge
            ->method('challenge')
            ->willReturn($this->makeContext(isComplete: false, response: 'server-challenge'));

        $this->mockQueue
            ->method('sendMessage')
            ->willReturnCallback(function (LdapMessageResponse $response) use (&$sent): ServerQueue {
                $sent[] = $response;

                return $this->mockQueue;
            });

        $this->mockQueue
            ->method('getMessage')
            ->willReturn(new LdapMessageRequest(
                2,
                $request,
            ));

        try {
            $this->subject->run($this->makeInput());
            self::fail('The request was accepted mid exchange.');
        } catch (ResponseAlreadySentException) {
        }

        $refusal = $sent[1]->getResponse();
        self::assertSame(
            2,
            $sent[1]->getMessageId(),
        );
        self::assertInstanceOf(
            LdapResult::class,
            $refusal,
        );
        self::assertSame(
            $responseClass,
            $refusal::class,
        );
        self::assertSame(
            ResultCode::OPERATIONS_ERROR,
            $refusal->getResultCode(),
        );
    }

    #[DataProvider('answeredFailures')]
    public function test_a_failure_in_a_later_round_is_answered_on_that_rounds_message_id(
        Throwable $failure,
        int $resultCode,
    ): void {
        $sent = [];
        $this->givenTheSecondRoundFailsWith($failure);
        $this->mockQueue
            ->method('sendMessage')
            ->willReturnCallback(function (LdapMessageResponse $response) use (&$sent): ServerQueue {
                $sent[] = $response;

                return $this->mockQueue;
            });

        try {
            $this->subject->run($this->makeInput());
            self::fail('The failure was not answered.');
        } catch (ResponseAlreadySentException $e) {
            self::assertSame(
                $resultCode,
                $e->getCode(),
            );
        }

        $answer = $sent[1]->getResponse();
        self::assertSame(
            2,
            $sent[1]->getMessageId(),
        );
        self::assertInstanceOf(
            LdapResult::class,
            $answer,
        );
        self::assertSame(
            $resultCode,
            $answer->getResultCode(),
        );
    }

    /**
     * @return array<string, array{Throwable, int}>
     */
    public static function answeredFailures(): array
    {
        return [
            'refused' => [
                new OperationException(
                    'Invalid credentials.',
                    ResultCode::INVALID_CREDENTIALS,
                ),
                ResultCode::INVALID_CREDENTIALS,
            ],
            'storage unavailable' => [
                new StorageIoException('The connection to the database was lost.'),
                ResultCode::UNAVAILABLE,
            ],
            'storage busy' => [
                new StorageBusyException('The transaction kept conflicting with concurrent writes.'),
                ResultCode::BUSY,
            ],
        ];
    }

    public function test_an_unrecoverable_failure_in_a_later_round_ends_the_session_unanswered(): void
    {
        $this->givenTheSecondRoundFailsWith(new ProtocolException('The message could not be processed.'));
        $this->mockQueue
            ->expects(self::once())
            ->method('sendMessage');

        $this->expectException(ProtocolException::class);

        $this->subject->run($this->makeInput());
    }

    public function test_a_continuation_that_fails_to_decode_is_answered_on_its_own_message_id(): void
    {
        $sent = [];

        $this->mockChallenge
            ->method('challenge')
            ->willReturn($this->makeContext(isComplete: false, response: 'server-challenge'));

        $this->mockQueue
            ->method('sendMessage')
            ->willReturnCallback(function (LdapMessageResponse $response) use (&$sent): ServerQueue {
                $sent[] = $response;

                return $this->mockQueue;
            });

        $this->mockQueue
            ->method('getMessage')
            ->willThrowException(new MessageDecodeException(
                2,
                0,
                'The request holds more elements than the server allows.',
                resultCode: ResultCode::ADMIN_LIMIT_EXCEEDED,
            ));

        try {
            $this->subject->run($this->makeInput());
            self::fail('The continuation was not answered.');
        } catch (ResponseAlreadySentException $e) {
            self::assertSame(
                ResultCode::ADMIN_LIMIT_EXCEEDED,
                $e->getCode(),
            );
        }

        $answer = $sent[1]->getResponse();
        self::assertSame(
            2,
            $sent[1]->getMessageId(),
        );
        self::assertInstanceOf(
            BindResponse::class,
            $answer,
        );
        self::assertSame(
            ResultCode::ADMIN_LIMIT_EXCEEDED,
            $answer->getResultCode(),
        );
    }

    #[DataProvider('unanswerableDecodeFailures')]
    public function test_a_message_mid_exchange_that_fails_to_decode_unanswerably_ends_the_session(
        MessageDecodeException $failure,
    ): void {
        $this->mockChallenge
            ->method('challenge')
            ->willReturn($this->makeContext(isComplete: false, response: 'server-challenge'));

        $this->mockQueue
            ->expects(self::once())
            ->method('sendMessage');

        $this->mockQueue
            ->method('getMessage')
            ->willThrowException($failure);

        $this->expectExceptionObject($failure);

        $this->subject->run($this->makeInput());
    }

    /**
     * @return array<string, array{MessageDecodeException}>
     */
    public static function unanswerableDecodeFailures(): array
    {
        return [
            'an abandon' => [
                new MessageDecodeException(
                    2,
                    16,
                    'The abandon request is malformed.',
                ),
            ],
            'message ID 0' => [
                new MessageDecodeException(
                    0,
                    0,
                    'The bind request is malformed.',
                ),
            ],
        ];
    }

    /**
     * @return array<string, array{RequestInterface, string}>
     */
    public static function otherRequests(): array
    {
        return [
            'start tls' => [
                new ExtendedRequest(ExtendedRequest::OID_START_TLS),
                ExtendedResponse::class,
            ],
            'who am i' => [
                new ExtendedRequest(ExtendedRequest::OID_WHOAMI),
                ExtendedResponse::class,
            ],
            'cancel' => [
                new CancelRequest(1),
                ExtendedResponse::class,
            ],
            'search' => [
                (new SearchRequest(Filters::present('objectClass')))->base('dc=foo,dc=bar'),
                SearchResultDone::class,
            ],
            'delete' => [
                new DeleteRequest('cn=foo,dc=foo,dc=bar'),
                DeleteResponse::class,
            ],
        ];
    }

    public function test_an_abandon_mid_exchange_is_ignored(): void
    {
        $this->mockChallenge
            ->method('challenge')
            ->willReturnOnConsecutiveCalls(
                $this->makeContext(isComplete: false, response: 'server-challenge'),
                $this->makeContext(isComplete: true, response: 'server-final'),
            );

        $this->mockQueue
            ->expects(self::once())
            ->method('sendMessage');

        $this->mockQueue
            ->method('getMessage')
            ->willReturnOnConsecutiveCalls(
                new LdapMessageRequest(
                    2,
                    new AbandonRequest(1),
                ),
                new LdapMessageRequest(
                    3,
                    new SaslBindRequest(self::MECH, 'creds'),
                ),
            );

        $result = $this->subject->run($this->makeInput());

        self::assertSame(
            3,
            $result->getLastMessage()->getMessageId(),
        );
    }

    /**
     * @return iterable<string, array{int}>
     */
    public static function noResponseOperationTags(): iterable
    {
        yield 'an abandon' => [16];
        yield 'an unbind' => [2];
    }

    #[DataProvider('noResponseOperationTags')]
    public function test_a_request_with_no_response_refused_for_room_mid_exchange_is_passed_over(
        int $operationTag,
    ): void {
        $this->mockChallenge
            ->method('challenge')
            ->willReturnOnConsecutiveCalls(
                $this->makeContext(
                    isComplete: false,
                    response: 'server-challenge',
                ),
                $this->makeContext(
                    isComplete: true,
                    response: 'server-final',
                ),
            );

        $this->mockQueue
            ->expects(self::once())
            ->method('sendMessage');

        $reads = 0;
        $this->mockQueue
            ->method('getMessage')
            ->willReturnCallback(static function () use (&$reads, $operationTag): LdapMessageRequest {
                if ($reads++ === 0) {
                    throw new RequestRefusedException(
                        2,
                        $operationTag,
                        'The request is larger than the server will hold.',
                        resultCode: ResultCode::ADMIN_LIMIT_EXCEEDED,
                    );
                }

                return new LdapMessageRequest(
                    3,
                    new SaslBindRequest(
                        self::MECH,
                        'creds',
                    ),
                );
            });

        $result = $this->subject->run($this->makeInput());

        self::assertSame(
            3,
            $result->getLastMessage()->getMessageId(),
        );
    }

    public function test_it_rejects_an_abandon_carrying_a_zero_message_id(): void
    {
        $this->mockChallenge
            ->method('challenge')
            ->willReturn($this->makeContext(isComplete: false, response: 'server-challenge'));

        $this->mockQueue
            ->method('getMessage')
            ->willReturn(new LdapMessageRequest(
                0,
                new AbandonRequest(1),
            ));

        self::expectException(RequestValidationException::class);

        $this->subject->run($this->makeInput());
    }

    public function test_it_rejects_a_continuation_carrying_a_zero_message_id(): void
    {
        $this->mockChallenge
            ->method('challenge')
            ->willReturn($this->makeContext(isComplete: false, response: 'server-challenge'));

        $this->mockQueue
            ->expects(self::once())
            ->method('sendMessage'); // SASL_BIND_IN_PROGRESS only; a zero ID cannot frame a response

        $this->mockQueue
            ->expects(self::once())
            ->method('getMessage')
            ->willReturn(new LdapMessageRequest(
                0,
                new SaslBindRequest('PLAIN'),
            ));

        self::expectException(RequestValidationException::class);

        $this->subject->run($this->makeInput());
    }

    public function test_it_accepts_a_continuation_reusing_the_initial_message_id(): void
    {
        $this->mockChallenge
            ->method('challenge')
            ->willReturnOnConsecutiveCalls(
                $this->makeContext(isComplete: false, response: 'server-challenge'),
                $this->makeContext(isComplete: true, response: 'server-final'),
            );

        $this->mockQueue->method('sendMessage');
        $this->mockQueue
            ->method('getMessage')
            ->willReturn(new LdapMessageRequest(
                1,
                new SaslBindRequest('PLAIN', 'creds'),
            ));

        $result = $this->subject->run($this->makeInput());

        self::assertSame(
            1,
            $result->getLastMessage()->getMessageId(),
        );
    }

    public function test_cram_md5_credentials_in_the_initial_bind_do_not_authenticate(): void
    {
        $password = '12345';
        $authenticator = $this->createMock(PasswordAuthenticatableInterface::class);
        $authenticator->method('getSaslIdentity')
            ->willReturn(new SaslIdentity(
                [$password],
                new Dn('cn=user,dc=foo,dc=bar'),
            ));

        $subject = $this->makeSubject($authenticator);

        // A digest computed offline over an empty challenge, sent before the server issued one.
        $forged = 'user ' . hash_hmac('md5', '', $password);

        $result = $subject->run(new SaslExchangeInput(
            challenge: (new CramMD5Mechanism())->challenge(serverMode: true),
            mechName: MechanismName::CRAM_MD5,
            initialMessage: new LdapMessageRequest(1, new SaslBindRequest('CRAM-MD5', $forged)),
            initialCredentials: $forged,
        ));

        self::assertFalse($result->getContext()->isAuthenticated());
    }

    private function makeSubject(PasswordAuthenticatableInterface $authenticator): SaslExchange
    {
        return new SaslExchange(
            queue: $this->mockQueue,
            decodeFailures: new DecodeFailureResponder(
                $this->mockQueue,
                $this->fromConnectionScope(ServerAuthorization::class),
            ),
            responseFactory: new ResponseFactory(),
            optionsBuilderFactory: new MechanismOptionsBuilderFactory(
                $authenticator,
                $this->fromContainer(
                    PasswordStorageService::class,
                    options: TestServerOptions::cheaplyHashed(),
                ),
                $this->fromContainer(ScramCredentialChooser::class),
            ),
            criticalControls: new CriticalControlValidator(),
            policyContext: $this->policyContext,
        );
    }

    private function givenTheSecondRoundFailsWith(Throwable $failure): void
    {
        $rounds = 0;

        $this->mockChallenge
            ->method('challenge')
            ->willReturnCallback(function () use (&$rounds, $failure): SaslContext {
                if (++$rounds === 1) {
                    return $this->makeContext(
                        isComplete: false,
                        response: 'server-challenge',
                    );
                }

                throw $failure;
            });
        $this->mockQueue
            ->method('getMessage')
            ->willReturn(new LdapMessageRequest(
                2,
                new SaslBindRequest(
                    self::MECH,
                    'creds',
                ),
            ));
    }

    private function makeInput(?string $initialCredentials = null): SaslExchangeInput
    {
        return new SaslExchangeInput(
            challenge: $this->mockChallenge,
            mechName: MechanismName::from(self::MECH),
            initialMessage: new LdapMessageRequest(1, new SaslBindRequest(self::MECH)),
            initialCredentials: $initialCredentials,
        );
    }

    private function makeContext(
        bool $isComplete,
        bool $isAuthenticated = true,
        ?string $response = null,
    ): SaslContext {
        return (new SaslContext())
            ->setIsComplete($isComplete)
            ->setIsAuthenticated($isAuthenticated)
            ->setResponse($response);
    }
}
