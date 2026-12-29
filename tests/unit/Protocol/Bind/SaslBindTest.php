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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\Bind;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\SaslNegotiationAbortedException;
use FreeDSx\Ldap\Exception\ResponseAlreadySentException;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Request\AnonBindRequest;
use FreeDSx\Ldap\Operation\Request\SaslBindRequest;
use FreeDSx\Ldap\Operation\Request\SimpleBindRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Authorization\AuthzIdResolver;
use FreeDSx\Ldap\Protocol\Authorization\ProxyGrant;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Protocol\Bind\Sasl\OptionsBuilder\MechanismOptionsBuilderFactory;
use FreeDSx\Ldap\Protocol\Bind\Sasl\OfferedSaslMechanisms;
use FreeDSx\Ldap\Protocol\Bind\Sasl\SaslAuthorizer;
use FreeDSx\Ldap\Protocol\Bind\Sasl\SaslExchange;
use FreeDSx\Ldap\Protocol\Bind\Sasl\Scram\ScramCredentialChooser;
use FreeDSx\Ldap\Protocol\Bind\SaslBind;
use FreeDSx\Ldap\Protocol\DecodeFailureResponder;
use FreeDSx\Ldap\Protocol\Factory\ResponseFactory;
use FreeDSx\Ldap\Server\Middleware\Control\CriticalControlValidator;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyContext;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyGateInterface;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NoCredentialPolicyGate;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\ManagerElevation;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\NodeElevation;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\SaslBindPolicyEnforcer;
use FreeDSx\Ldap\Server\Backend\Auth\SaslIdentity;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeBindMechanismRecorder;
use FreeDSx\Ldap\Server\Config\SaslMechanism;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\OperationAuditor;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordBindAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Sasl\Mechanism\MechanismName;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Protocol\ProxyTargetPolicyFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class SaslBindTest extends TestCase
{
    use ServerContainerTrait;

    private SaslBind $subject;

    private ServerQueue&MockObject $mockQueue;

    private PasswordAuthenticatableInterface&MockObject $mockAuthenticator;

    protected function setUp(): void
    {
        $this->mockQueue = $this->createMock(ServerQueue::class);
        $this->mockAuthenticator = $this->createMock(PasswordAuthenticatableInterface::class);

        $this->subject = new SaslBind(
            queue: $this->mockQueue,
            exchange: $this->makeExchange(),
            authorizer: $this->authorizer($this->authzIdResolver()),
            credentialPolicy: new NoCredentialPolicyGate(),
            mechanisms: new OfferedSaslMechanisms([SaslMechanism::Plain]),
        );
    }

    public function test_it_supports_sasl_bind_requests(): void
    {
        self::assertTrue($this->subject->supports(new LdapMessageRequest(
            1,
            new SaslBindRequest('PLAIN'),
        )));
    }

    public function test_it_does_not_support_other_bind_request_types(): void
    {
        self::assertFalse($this->subject->supports(new LdapMessageRequest(
            1,
            new AnonBindRequest(),
        )));
        self::assertFalse($this->subject->supports(new LdapMessageRequest(
            1,
            new SimpleBindRequest('foo', 'bar'),
        )));
    }

    public function test_it_validates_the_ldap_version(): void
    {
        $this->mockQueue
            ->expects(self::never())
            ->method('sendMessage');

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::PROTOCOL_ERROR);

        $this->subject->bind(new LdapMessageRequest(
            1,
            (new SaslBindRequest('PLAIN'))->setVersion(2),
        ));
    }

    public function test_it_throws_for_an_unsupported_mechanism(): void
    {
        $this->mockQueue
            ->expects(self::never())
            ->method('sendMessage');

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::AUTH_METHOD_UNSUPPORTED);

        $this->subject->bind(new LdapMessageRequest(
            1,
            new SaslBindRequest('GSSAPI'),
        ));
    }

    public function test_it_can_authenticate_with_plain(): void
    {
        // PLAIN credential format: "authzid\x00authcid\x00passwd", with an explicit authzid naming the same identity.
        $credentials = "cn=user,dc=foo,dc=bar\x00cn=user,dc=foo,dc=bar\x0012345";
        $identity = new SaslIdentity(
            ['12345'],
            new Dn('cn=user,dc=foo,dc=bar'),
        );

        $this->mockAuthenticator
            ->expects(self::once())
            ->method('getSaslIdentity')
            ->with('cn=user,dc=foo,dc=bar', MechanismName::PLAIN)
            ->willReturn($identity);

        $this->mockQueue
            ->expects(self::once())
            ->method('sendMessage');

        $token = $this->subject->bind(new LdapMessageRequest(
            1,
            new SaslBindRequest('PLAIN', $credentials),
        ));

        self::assertInstanceOf(
            BindToken::class,
            $token,
        );
        self::assertSame(
            'cn=user,dc=foo,dc=bar',
            $token->getUsername(),
        );
    }

    public function test_an_identity_the_credential_policy_refuses_is_refused_as_an_unknown_name(): void
    {
        $this->mockAuthenticator
            ->method('getSaslIdentity')
            ->willReturn(new SaslIdentity(
                ['12345'],
                new Dn('cn=user,dc=foo,dc=bar'),
            ));
        $enforcer = $this->createMock(SaslBindPolicyEnforcer::class);
        $enforcer
            ->expects(self::once())
            ->method('delayUnknown')
            ->with('cn=user,dc=foo,dc=bar');
        $enforcer
            ->expects(self::never())
            ->method('preBind');
        $credentialPolicy = $this->createStub(CredentialPolicyGateInterface::class);
        $credentialPolicy
            ->method('refuses')
            ->willReturn(true);

        self::expectException(ResponseAlreadySentException::class);
        self::expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subjectWith(
            $this->authzIdResolver(),
            $enforcer,
            credentialPolicy: $credentialPolicy,
        )->bind(new LdapMessageRequest(
            1,
            new SaslBindRequest(
                'PLAIN',
                "\x00cn=user,dc=foo,dc=bar\x0012345",
            ),
        ));
    }

    public function test_it_honors_a_proxy_authz_id_when_the_grant_is_present(): void
    {
        // PLAIN authzid (dn:) distinct from the authenticated identity: a proxy request.
        $credentials = "dn:cn=alice,dc=foo,dc=bar\x00cn=admin,dc=foo,dc=bar\x0012345";
        $identity = new SaslIdentity(
            ['12345'],
            new Dn('cn=admin,dc=foo,dc=bar'),
        );

        $this->mockAuthenticator
            ->expects(self::once())
            ->method('getSaslIdentity')
            ->with('cn=admin,dc=foo,dc=bar', MechanismName::PLAIN)
            ->willReturn($identity);

        $accessControl = $this->createMock(AccessControlInterface::class);
        $accessControl->method('mayUseControl')->willReturn(true);
        $backend = $this->createMock(ReadBackendInterface::class);
        $backend->method('get')->willReturn(new Entry(new Dn('cn=alice,dc=foo,dc=bar')));

        $this->mockQueue
            ->expects(self::once())
            ->method('sendMessage');

        $token = $this->subjectWith($this->resolverWith(
            $accessControl,
            $backend,
        ))->bind(new LdapMessageRequest(
            1,
            new SaslBindRequest('PLAIN', $credentials),
        ));

        self::assertInstanceOf(
            BindToken::class,
            $token,
        );
        self::assertSame(
            'cn=alice,dc=foo,dc=bar',
            $token->getResolvedDn()->toString(),
        );
        self::assertSame(
            'cn=admin,dc=foo,dc=bar',
            $token->getAuthorizingDn()?->toString(),
        );
    }

    public function test_a_proxied_bind_applies_the_password_policy_to_the_authenticating_identity(): void
    {
        $attempt = $this->attempt();
        $enforcer = $this->createMock(SaslBindPolicyEnforcer::class);
        $enforcer
            ->expects(self::once())
            ->method('preBind')
            ->with(
                'cn=admin,dc=foo,dc=bar',
                self::callback(static fn(Dn $dn): bool => $dn->toString() === 'cn=admin,dc=foo,dc=bar'),
            )
            ->willReturn($attempt);
        $enforcer
            ->expects(self::once())
            ->method('recordSuccess')
            ->with($attempt);

        $token = $this->proxiedPlainBind($enforcer);

        self::assertSame(
            'cn=alice,dc=foo,dc=bar',
            $token->getResolvedDn()->toString(),
        );
    }

    public function test_a_locked_identity_is_refused_before_its_authz_id_is_considered(): void
    {
        $enforcer = $this->createMock(SaslBindPolicyEnforcer::class);
        $enforcer
            ->method('preBind')
            ->willThrowException(new OperationException(
                'Invalid credentials.',
                ResultCode::INVALID_CREDENTIALS,
            ));
        $accessControl = $this->createMock(AccessControlInterface::class);
        $accessControl
            ->expects(self::never())
            ->method('mayUseControl');

        self::expectException(ResponseAlreadySentException::class);
        self::expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->refusedAuthzIdBind(
            $accessControl,
            $enforcer,
        );
    }

    public function test_a_refused_authz_id_records_no_success(): void
    {
        $enforcer = $this->createMock(SaslBindPolicyEnforcer::class);
        $enforcer
            ->method('preBind')
            ->willReturn($this->attempt());
        $enforcer
            ->expects(self::never())
            ->method('recordSuccess');

        self::expectException(ResponseAlreadySentException::class);
        self::expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->refusedAuthzIdBind(
            $this->createMock(AccessControlInterface::class),
            $enforcer,
        );
    }

    public function test_a_refused_authz_id_logs_the_failure_against_the_authenticating_identity(): void
    {
        $logger = new RecordingLogger();

        try {
            $this->refusedAuthzIdBind(
                $this->createMock(AccessControlInterface::class),
                eventLogger: new EventLogger(
                    $logger,
                    EventLogPolicy::all(),
                ),
            );
            self::fail('Expected the bind to be refused.');
        } catch (ResponseAlreadySentException) {
        }

        $failures = array_values(array_filter(
            $logger->records,
            static fn(array $record): bool => ($record['context'][EventContext::EVENT] ?? null)
                === ServerEvent::BindFailure->value,
        ));
        self::assertCount(
            1,
            $failures,
        );
        self::assertSame(
            [EventContext::USERNAME => 'cn=admin,dc=foo,dc=bar'],
            $failures[0]['context'][EventContext::SUBJECT] ?? null,
        );
    }

    public function test_an_identity_that_must_change_its_password_may_not_assume_another(): void
    {
        $enforcer = $this->createMock(SaslBindPolicyEnforcer::class);
        $enforcer
            ->method('mustChangePassword')
            ->willReturn(true);

        self::expectException(ResponseAlreadySentException::class);
        self::expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->proxiedPlainBind($enforcer);
    }

    public function test_a_proxy_authz_id_without_the_grant_is_refused_as_invalid_credentials(): void
    {
        $credentials = "dn:cn=alice,dc=foo,dc=bar\x00cn=admin,dc=foo,dc=bar\x0012345";
        $identity = new SaslIdentity(
            ['12345'],
            new Dn('cn=admin,dc=foo,dc=bar'),
        );

        $this->mockAuthenticator
            ->method('getSaslIdentity')
            ->willReturn($identity);

        $accessControl = $this->createMock(AccessControlInterface::class);
        $accessControl->method('mayUseControl')->willReturn(false);

        $this->mockQueue
            ->expects(self::once())
            ->method('sendMessage');

        self::expectException(ResponseAlreadySentException::class);
        self::expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subjectWith($this->resolverWith(
            $accessControl,
            $this->createMock(ReadBackendInterface::class),
        ))->bind(new LdapMessageRequest(
            1,
            new SaslBindRequest('PLAIN', $credentials),
        ));
    }

    public function test_a_malformed_authz_id_is_refused_as_invalid_credentials(): void
    {
        // 'bogus' is neither empty, a dn:, nor a u: form, and differs from the authcid.
        $credentials = "bogus\x00cn=admin,dc=foo,dc=bar\x0012345";
        $identity = new SaslIdentity(
            ['12345'],
            new Dn('cn=admin,dc=foo,dc=bar'),
        );

        $this->mockAuthenticator
            ->method('getSaslIdentity')
            ->willReturn($identity);

        $this->mockQueue
            ->expects(self::once())
            ->method('sendMessage');

        self::expectException(ResponseAlreadySentException::class);
        self::expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject->bind(new LdapMessageRequest(
            1,
            new SaslBindRequest('PLAIN', $credentials),
        ));
    }

    public function test_it_throws_invalid_credentials_when_plain_authentication_fails(): void
    {
        $credentials = "user\x00cn=user,dc=foo,dc=bar\x00wrong";

        // Returning null means identity not found → validate() returns false → INVALID_CREDENTIALS.
        $this->mockAuthenticator
            ->expects(self::once())
            ->method('getSaslIdentity')
            ->with('cn=user,dc=foo,dc=bar', MechanismName::PLAIN)
            ->willReturn(null);

        // The failure response is sent here, so the dispatcher must be told not to send a second one.
        $this->mockQueue
            ->expects(self::once())
            ->method('sendMessage');

        self::expectException(ResponseAlreadySentException::class);
        self::expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject->bind(new LdapMessageRequest(
            1,
            new SaslBindRequest('PLAIN', $credentials),
        ));
    }

    public function test_challenge_mechanism_sends_invalid_credentials_on_authentication_failure(): void
    {
        $subject = new SaslBind(
            queue: $this->mockQueue,
            exchange: $this->makeExchange(),
            authorizer: $this->authorizer($this->authzIdResolver()),
            credentialPolicy: new NoCredentialPolicyGate(),
            mechanisms: new OfferedSaslMechanisms([SaslMechanism::CramMd5]),
        );

        // Return a real identity so the HMAC callable runs; the client digest is wrong so
        // the challenge will set isAuthenticated=false and isComplete=true.
        $identity = new SaslIdentity(
            ['correctpassword'],
            new Dn('cn=user,dc=foo,dc=bar'),
        );

        $this->mockAuthenticator
            ->method('getSaslIdentity')
            ->willReturn($identity);

        // First sendMessage: SASL_BIND_IN_PROGRESS (the server challenge).
        // Second sendMessage: INVALID_CREDENTIALS (the failure response).
        $this->mockQueue
            ->expects(self::exactly(2))
            ->method('sendMessage');

        // Client responds with a syntactically valid CRAM-MD5 response but the wrong HMAC.
        // CRAM-MD5 response format: "<username> <32-char-hex-md5>"
        $this->mockQueue
            ->expects(self::once())
            ->method('getMessage')
            ->willReturn(new LdapMessageRequest(
                2,
                new SaslBindRequest(
                    'CRAM-MD5',
                    'cn=user,dc=foo,dc=bar aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                ),
            ));

        self::expectException(ResponseAlreadySentException::class);
        self::expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $subject->bind(new LdapMessageRequest(
            1,
            new SaslBindRequest('CRAM-MD5'),
        ));
    }

    public function test_a_failure_finishing_a_later_round_is_answered_on_its_message_id(): void
    {
        $sent = [];
        $enforcer = $this->createMock(SaslBindPolicyEnforcer::class);
        $enforcer
            ->method('recordFailure')
            ->willThrowException(new StorageIoException('The connection to the database was lost.'));
        $subject = new SaslBind(
            queue: $this->mockQueue,
            exchange: $this->makeExchange(),
            authorizer: $this->authorizer($this->authzIdResolver()),
            credentialPolicy: new NoCredentialPolicyGate(),
            mechanisms: new OfferedSaslMechanisms([SaslMechanism::CramMd5]),
            policyEnforcer: $enforcer,
        );
        $this->mockAuthenticator
            ->method('getSaslIdentity')
            ->willReturn(new SaslIdentity(
                ['correctpassword'],
                new Dn('cn=user,dc=foo,dc=bar'),
            ));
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
                new SaslBindRequest(
                    'CRAM-MD5',
                    'cn=user,dc=foo,dc=bar aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                ),
            ));

        try {
            $subject->bind(new LdapMessageRequest(
                1,
                new SaslBindRequest('CRAM-MD5'),
            ));
            self::fail('The failure was not answered.');
        } catch (ResponseAlreadySentException $e) {
            self::assertSame(
                ResultCode::UNAVAILABLE,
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
            ResultCode::UNAVAILABLE,
            $answer->getResultCode(),
        );
    }

    public function test_a_failed_exchange_with_no_secret_to_check_is_delayed_without_charging_an_account(): void
    {
        $enforcer = $this->createMock(SaslBindPolicyEnforcer::class);
        $enforcer
            ->expects(self::once())
            ->method('delayUnknown')
            ->with('cn=user,dc=foo,dc=bar');
        $enforcer
            ->expects(self::never())
            ->method('recordFailure');
        $subject = new SaslBind(
            queue: $this->mockQueue,
            exchange: $this->makeExchange(),
            authorizer: $this->authorizer($this->authzIdResolver()),
            credentialPolicy: new NoCredentialPolicyGate(),
            mechanisms: new OfferedSaslMechanisms([SaslMechanism::CramMd5]),
            policyEnforcer: $enforcer,
        );
        $this->mockAuthenticator
            ->method('getSaslIdentity')
            ->willReturn(null);
        $this->mockQueue
            ->method('getMessage')
            ->willReturn(new LdapMessageRequest(
                2,
                new SaslBindRequest(
                    'CRAM-MD5',
                    'cn=user,dc=foo,dc=bar aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                ),
            ));

        $this->expectException(ResponseAlreadySentException::class);

        $subject->bind(new LdapMessageRequest(
            1,
            new SaslBindRequest('CRAM-MD5'),
        ));
    }

    public function test_it_throws_runtime_exception_when_bind_is_called_with_a_non_sasl_request(): void
    {
        $this->mockQueue->expects(self::never())->method('sendMessage');

        self::expectException(RuntimeException::class);

        $this->subject->bind(new LdapMessageRequest(
            1,
            new SimpleBindRequest('cn=user', 'pass'),
        ));
    }

    /**
     * RFC 4511 4.2.1 names an AuthenticationChoice other than sasl as a way to abandon the negotiation.
     */
    public function test_a_simple_bind_during_the_exchange_aborts_the_negotiation(): void
    {
        $subject = new SaslBind(
            queue: $this->mockQueue,
            exchange: $this->makeExchange(),
            authorizer: $this->authorizer($this->authzIdResolver()),
            credentialPolicy: new NoCredentialPolicyGate(),
            mechanisms: new OfferedSaslMechanisms([SaslMechanism::CramMd5]),
        );

        // Only the challenge; the aborting bind is answered where it is dispatched, not refused here.
        $this->mockQueue
            ->expects(self::once())
            ->method('sendMessage');

        $this->mockQueue
            ->expects(self::once())
            ->method('getMessage')
            ->willReturn(new LdapMessageRequest(
                2,
                new SimpleBindRequest('foo', 'bar'),
            ));

        self::expectException(SaslNegotiationAbortedException::class);

        $subject->bind(new LdapMessageRequest(
            1,
            new SaslBindRequest('CRAM-MD5'),
        ));
    }

    private function makeExchange(): SaslExchange
    {
        return new SaslExchange(
            $this->mockQueue,
            new DecodeFailureResponder(
                $this->mockQueue,
                $this->fromConnectionScope(ServerAuthorization::class),
            ),
            new ResponseFactory(),
            new MechanismOptionsBuilderFactory(
                $this->mockAuthenticator,
                $this->fromContainer(
                    PasswordStorageService::class,
                    options: TestServerOptions::cheaplyHashed(),
                ),
                $this->fromContainer(ScramCredentialChooser::class),
            ),
            new CriticalControlValidator(),
            new PasswordPolicyContext(),
        );
    }

    private function authzIdResolver(): AuthzIdResolver
    {
        return $this->resolverWith(
            $this->createMock(AccessControlInterface::class),
            $this->createMock(ReadBackendInterface::class),
        );
    }

    private function authorizer(AuthzIdResolver $resolver): SaslAuthorizer
    {
        return new SaslAuthorizer(
            $resolver,
            new NodeElevation(
                NodeFixture::identities($this->createStub(ReadEntryInterface::class)),
                new AttributeTypeSpelling(SchemaResource::Core->load()),
                NodeFixture::admission(),
                new NodeBindMechanismRecorder($this->createStub(WriteHandlerInterface::class)),
            ),
        );
    }

    private function resolverWith(
        AccessControlInterface $accessControl,
        ReadBackendInterface $backend,
    ): AuthzIdResolver {
        return new AuthzIdResolver(
            new ProxyGrant(
                $accessControl,
                new ManagerElevation(),
            ),
            $backend,
            $this->createMock(BindNameResolverInterface::class),
            new AttributeTypeSpelling(SchemaResource::Core->load()),
            new EventLogger(null),
            new NoCredentialPolicyGate(),
            ProxyTargetPolicyFixture::policy(),
        );
    }

    private function subjectWith(
        AuthzIdResolver $resolver,
        ?SaslBindPolicyEnforcer $enforcer = null,
        ?EventLogger $eventLogger = null,
        CredentialPolicyGateInterface $credentialPolicy = new NoCredentialPolicyGate(),
    ): SaslBind {
        return new SaslBind(
            queue: $this->mockQueue,
            exchange: $this->makeExchange(),
            authorizer: $this->authorizer($resolver),
            credentialPolicy: $credentialPolicy,
            mechanisms: new OfferedSaslMechanisms([SaslMechanism::Plain]),
            auditor: new OperationAuditor($eventLogger ?? new EventLogger(null)),
            policyEnforcer: $enforcer,
        );
    }

    /**
     * Binds cn=admin by PLAIN with the right password and an authzid naming cn=alice, which it has no grant to assume.
     *
     * @throws OperationException
     */
    private function refusedAuthzIdBind(
        AccessControlInterface $accessControl,
        ?SaslBindPolicyEnforcer $enforcer = null,
        ?EventLogger $eventLogger = null,
    ): void {
        $this->mockAuthenticator
            ->method('getSaslIdentity')
            ->willReturn(new SaslIdentity(
                ['12345'],
                new Dn('cn=admin,dc=foo,dc=bar'),
            ));

        $this->subjectWith(
            $this->resolverWith(
                $accessControl,
                $this->createMock(ReadBackendInterface::class),
            ),
            $enforcer,
            $eventLogger,
        )->bind(new LdapMessageRequest(
            1,
            new SaslBindRequest(
                'PLAIN',
                "dn:cn=alice,dc=foo,dc=bar\x00cn=admin,dc=foo,dc=bar\x0012345",
            ),
        ));
    }

    private function attempt(): PasswordBindAttempt
    {
        return new PasswordBindAttempt(
            name: 'cn=admin,dc=foo,dc=bar',
            dn: new Dn('cn=admin,dc=foo,dc=bar'),
            uuid: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
            state: new UserPasswordState(),
            policy: new PasswordPolicy(),
        );
    }

    /**
     * Binds cn=admin by PLAIN with an authzid naming cn=alice, under a grant to assume it.
     */
    private function proxiedPlainBind(SaslBindPolicyEnforcer $enforcer): BindToken
    {
        $this->mockAuthenticator
            ->method('getSaslIdentity')
            ->willReturn(new SaslIdentity(
                ['12345'],
                new Dn('cn=admin,dc=foo,dc=bar'),
            ));
        $accessControl = $this->createMock(AccessControlInterface::class);
        $accessControl
            ->method('mayUseControl')
            ->willReturn(true);
        $backend = $this->createMock(ReadBackendInterface::class);
        $backend
            ->method('get')
            ->willReturn(new Entry(new Dn('cn=alice,dc=foo,dc=bar')));

        $token = $this->subjectWith(
            $this->resolverWith(
                $accessControl,
                $backend,
            ),
            $enforcer,
        )->bind(new LdapMessageRequest(
            1,
            new SaslBindRequest(
                'PLAIN',
                "dn:cn=alice,dc=foo,dc=bar\x00cn=admin,dc=foo,dc=bar\x0012345",
            ),
        ));
        self::assertInstanceOf(
            BindToken::class,
            $token,
        );

        return $token;
    }
}
