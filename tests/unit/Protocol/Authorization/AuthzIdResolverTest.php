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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\Authorization;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AccessDeniedException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Protocol\Authorization\AuthzIdResolver;
use FreeDSx\Ldap\Protocol\Authorization\ProxyGrant;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\EntrylessRight;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyGateInterface;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NoCredentialPolicyGate;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\ManagerElevation;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\EntryPin;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Protocol\ProxyTargetPolicyFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

final class AuthzIdResolverTest extends TestCase
{
    private const ADMIN_DN = 'cn=admin,dc=example,dc=com';

    private const PROXIED_DN = 'cn=alice,dc=example,dc=com';

    private AccessControlInterface&MockObject $accessControl;

    private ReadBackendInterface&MockObject $backend;

    private BindNameResolverInterface&MockObject $identityResolver;

    private RecordingLogger $logger;

    private AuthzIdResolver $subject;

    private BindToken $boundToken;

    protected function setUp(): void
    {
        $this->accessControl = $this->createMock(AccessControlInterface::class);
        $this->backend = $this->createMock(ReadBackendInterface::class);
        $this->identityResolver = $this->createMock(BindNameResolverInterface::class);
        $this->logger = new RecordingLogger();
        $this->subject = new AuthzIdResolver(
            new ProxyGrant(
                $this->accessControl,
                new ManagerElevation(),
            ),
            $this->backend,
            $this->identityResolver,
            new AttributeTypeSpelling(SchemaResource::Core->load()),
            new EventLogger(
                $this->logger,
                EventLogPolicy::all(),
            ),
            new NoCredentialPolicyGate(),
            ProxyTargetPolicyFixture::policy(),
        );
        $this->boundToken = BindToken::fromDn(
            self::ADMIN_DN,
        );
    }

    public function test_it_resolves_a_dn_authz_id_via_the_backend(): void
    {
        $this->backend
            ->method('get')
            ->willReturn(new Entry(new Dn(self::PROXIED_DN)));

        $entry = $this->subject->resolve(AuthzId::fromString('dn:' . self::PROXIED_DN));

        self::assertSame(
            self::PROXIED_DN,
            $entry?->getDn()->toString(),
        );
    }

    public function test_it_resolves_a_dn_authz_id_spelled_with_an_alias_through_its_primary_names(): void
    {
        $this->backend
            ->expects(self::once())
            ->method('get')
            ->with(new Dn(self::PROXIED_DN))
            ->willReturn(new Entry(new Dn(self::PROXIED_DN)));

        $entry = $this->subject->resolve(AuthzId::fromString('dn:commonName=alice,dc=example,dc=com'));

        self::assertSame(
            self::PROXIED_DN,
            $entry?->getDn()->toString(),
        );
    }

    public function test_assume_returns_the_authenticated_token_when_an_alias_spelled_dn_names_self(): void
    {
        $result = $this->subject->assume(
            $this->boundToken,
            AuthzId::fromString('dn:commonName=admin,dc=example,dc=com'),
        );

        self::assertSame(
            $this->boundToken,
            $result,
        );
    }

    public function test_it_resolves_a_username_authz_id_via_the_identity_resolver(): void
    {
        $this->identityResolver
            ->method('resolve')
            ->willReturn(new Entry(new Dn(self::PROXIED_DN)));

        $entry = $this->subject->resolve(AuthzId::fromString('u:alice'));

        self::assertSame(
            self::PROXIED_DN,
            $entry?->getDn()->toString(),
        );
    }

    public function test_an_authz_id_naming_a_registered_node_resolves_to_null(): void
    {
        $this->backend
            ->method('get')
            ->willReturn(new Entry(new Dn('cn=edge1,' . ConfigDn::Nodes->value)));

        self::assertNull($this->subject->resolve(
            AuthzId::fromString('dn:cn=edge1,' . ConfigDn::Nodes->value),
        ));
    }

    public function test_an_authz_id_naming_an_account_the_credential_policy_refuses_resolves_to_null(): void
    {
        $this->backend
            ->method('get')
            ->willReturn(new Entry(new Dn(self::PROXIED_DN)));
        $gate = $this->createStub(CredentialPolicyGateInterface::class);
        $gate
            ->method('refuses')
            ->willReturn(true);

        self::assertNull($this->subjectGatedBy($gate)->resolve(AuthzId::fromString('dn:' . self::PROXIED_DN)));
    }

    public function test_an_authz_id_naming_a_registered_node_is_not_put_to_the_credential_policy(): void
    {
        $this->backend
            ->method('get')
            ->willReturn(new Entry(new Dn('cn=edge1,' . ConfigDn::Nodes->value)));
        $gate = $this->createMock(CredentialPolicyGateInterface::class);
        $gate
            ->expects(self::never())
            ->method('refuses');

        $this->subjectGatedBy($gate)->resolve(AuthzId::fromString('dn:cn=edge1,' . ConfigDn::Nodes->value));
    }

    public function test_assume_is_denied_for_an_account_the_credential_policy_refuses_even_with_the_proxy_grant(): void
    {
        $this->accessControl
            ->method('mayUseControl')
            ->willReturn(true);
        $this->backend
            ->method('get')
            ->willReturn(new Entry(new Dn(self::PROXIED_DN)));
        $gate = $this->createStub(CredentialPolicyGateInterface::class);
        $gate
            ->method('refuses')
            ->willReturn(true);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::AUTHORIZATION_DENIED);

        $this->subjectGatedBy($gate)->assume(
            $this->boundToken,
            AuthzId::fromString('dn:' . self::PROXIED_DN),
        );
    }

    public function test_it_resolves_an_anonymous_authz_id_to_null(): void
    {
        self::assertNull($this->subject->resolve(AuthzId::fromString('')));
    }

    public function test_it_resolves_to_null_when_the_backend_throws(): void
    {
        $this->backend
            ->method('get')
            ->willThrowException(new OperationException(
                'No such object.',
                ResultCode::NO_SUCH_OBJECT,
            ));

        self::assertNull($this->subject->resolve(AuthzId::fromString('dn:' . self::PROXIED_DN)));
    }

    public function test_assume_returns_the_proxied_token_with_the_authorizing_dn(): void
    {
        $this->accessControl
            ->method('mayUseControl')
            ->willReturn(true);
        $this->backend
            ->method('get')
            ->willReturn(new Entry(new Dn(self::PROXIED_DN)));

        $token = $this->subject->assume(
            $this->boundToken,
            AuthzId::fromString('dn:' . self::PROXIED_DN),
        );

        if (!$token instanceof AuthenticatedTokenInterface) {
            self::fail('Expected an authenticated token.');
        }
        self::assertSame(
            self::PROXIED_DN,
            $token->getResolvedDn()->toString(),
        );
        self::assertSame(
            self::ADMIN_DN,
            $token->getAuthorizingDn()?->toString(),
        );
    }

    public function test_assume_denies_a_target_whose_account_is_disabled(): void
    {
        $this->accessControl
            ->method('mayUseControl')
            ->willReturn(true);
        $this->backend
            ->method('get')
            ->willReturn(Entry::fromArray(
                self::PROXIED_DN,
                [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
            ));

        try {
            $this->subject->assume(
                $this->boundToken,
                AuthzId::fromString('dn:' . self::PROXIED_DN),
            );
            self::fail('Acting as a disabled account should have been denied.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::AUTHORIZATION_DENIED,
                $e->getCode(),
            );
        }
        self::assertSame(
            ['dn:' . self::PROXIED_DN],
            $this->logger->valuesOf(
                ServerEvent::ProxyAuthorizationDenied,
                EventContext::AUTHZ_ID,
            ),
        );
    }

    #[DataProvider('anotherIdentityProvider')]
    public function test_a_denial_without_the_proxy_grant_is_logged_with_the_rule_that_decided_it(string $authzId): void
    {
        $this->accessControl
            ->method('mayUseControl')
            ->willReturn(false);
        $this->accessControl
            ->method('ruleBehind')
            ->with(
                EntrylessRight::Control,
                $this->boundToken,
                Control::OID_PROXY_AUTHORIZATION,
            )
            ->willReturn('no proxies');

        $this->assertDeniedByRule(
            $authzId,
            'no proxies',
        );
    }

    #[DataProvider('anotherIdentityProvider')]
    public function test_a_denial_of_the_target_is_logged_with_the_rule_that_decided_it(string $authzId): void
    {
        $this->backend
            ->method('get')
            ->willReturn(new Entry(new Dn(self::PROXIED_DN)));
        $this->accessControl
            ->method('mayUseControl')
            ->willReturn(true);
        $this->accessControl
            ->method('authorizeControl')
            ->willThrowException(new AccessDeniedException('not for this one'));

        $this->assertDeniedByRule(
            $authzId,
            'not for this one',
        );
    }

    public function test_a_denial_of_a_target_that_is_not_found_is_logged_without_a_rule(): void
    {
        $this->accessControl
            ->method('mayUseControl')
            ->willReturn(true);
        $this->backend
            ->method('get')
            ->willReturn(null);

        $this->assertDeniedByRule(
            'dn:' . self::PROXIED_DN,
            null,
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function anotherIdentityProvider(): iterable
    {
        yield 'an entry' => ['dn:' . self::PROXIED_DN];
        yield 'anonymous' => [''];
    }

    public function test_resolve_leaves_a_disabled_account_to_the_checks_of_its_own_bind(): void
    {
        $this->backend
            ->method('get')
            ->willReturn(Entry::fromArray(
                self::PROXIED_DN,
                [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
            ));

        self::assertSame(
            self::PROXIED_DN,
            $this->subject->resolve(AuthzId::fromString('dn:' . self::PROXIED_DN))?->getDn()->toString(),
        );
    }

    public function test_assume_ties_the_proxied_token_to_the_entry_of_the_session_it_acts_for(): void
    {
        $this->accessControl
            ->method('mayUseControl')
            ->willReturn(true);
        $this->backend
            ->method('get')
            ->willReturn(new Entry(new Dn(self::PROXIED_DN)));
        $session = BindToken::fromDn(self::ADMIN_DN);
        $session->pinToEntry(new EntryPin('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'));

        $token = $this->subject->assume(
            $session,
            AuthzId::fromString('dn:' . self::PROXIED_DN),
        );

        self::assertInstanceOf(
            BindToken::class,
            $token,
        );
        self::assertSame(
            'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
            $token->getAuthorizingEntryPin()?->entryUuid,
        );
    }

    public function test_assume_ties_the_proxied_token_to_the_entry_it_acts_as(): void
    {
        $this->accessControl
            ->method('mayUseControl')
            ->willReturn(true);
        $this->backend
            ->method('get')
            ->willReturn(Entry::fromArray(
                self::PROXIED_DN,
                ['entryUUID' => 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'],
            ));

        $token = $this->subject->assume(
            BindToken::fromDn(self::ADMIN_DN),
            AuthzId::fromString('dn:' . self::PROXIED_DN),
        );

        self::assertInstanceOf(
            BindToken::class,
            $token,
        );
        self::assertSame(
            'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
            $token->getEntryPin()?->entryUuid,
        );
    }

    public function test_assume_returns_the_authenticated_token_when_the_authz_id_names_self_by_dn(): void
    {
        $this->accessControl
            ->expects(self::never())
            ->method('mayUseControl');
        $this->accessControl
            ->expects(self::never())
            ->method('authorizeControl');

        $token = $this->subject->assume(
            $this->boundToken,
            AuthzId::fromString('dn:' . self::ADMIN_DN),
        );

        self::assertSame(
            $this->boundToken,
            $token,
        );
    }

    public function test_assume_returns_the_authenticated_token_when_the_authz_id_names_self_by_username(): void
    {
        $boundToken = BindToken::fromUsername('alice');
        $this->accessControl
            ->expects(self::never())
            ->method('mayUseControl');
        $this->accessControl
            ->expects(self::never())
            ->method('authorizeControl');

        $token = $this->subject->assume(
            $boundToken,
            AuthzId::fromString('u:alice'),
        );

        self::assertSame(
            $boundToken,
            $token,
        );
    }

    public function test_assume_returns_the_authenticated_token_when_a_username_names_the_entry_bound_by_dn(): void
    {
        $this->identityResolver
            ->method('resolve')
            ->with(
                'admin',
                $this->backend,
            )
            ->willReturn(new Entry(new Dn(self::ADMIN_DN)));
        $this->accessControl
            ->expects(self::never())
            ->method('mayUseControl');

        $token = $this->subject->assume(
            $this->boundToken,
            AuthzId::fromString('u:admin'),
        );

        self::assertSame(
            $this->boundToken,
            $token,
        );
    }

    public function test_assume_returns_the_authenticated_token_when_the_username_differs_only_in_case(): void
    {
        $boundToken = new BindToken(
            AuthzId::fromDn(new Dn(self::PROXIED_DN)),
            'alice',
        );
        $this->identityResolver
            ->method('resolve')
            ->willReturn(new Entry(new Dn(self::PROXIED_DN)));
        $this->accessControl
            ->expects(self::never())
            ->method('mayUseControl');

        $token = $this->subject->assume(
            $boundToken,
            AuthzId::fromString('u:ALICE'),
        );

        self::assertSame(
            $boundToken,
            $token,
        );
    }

    public function test_assume_is_denied_without_the_proxy_grant_when_a_username_names_another_entry(): void
    {
        $this->identityResolver
            ->method('resolve')
            ->willReturn(new Entry(new Dn(self::PROXIED_DN)));
        $this->accessControl
            ->method('mayUseControl')
            ->willReturn(false);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::AUTHORIZATION_DENIED);

        $this->subject->assume(
            $this->boundToken,
            AuthzId::fromString('u:alice'),
        );
    }

    public function test_assume_anonymous_returns_an_anonymous_token(): void
    {
        $this->accessControl
            ->method('mayUseControl')
            ->willReturn(true);

        $token = $this->subject->assume(
            $this->boundToken,
            AuthzId::fromString(''),
        );

        self::assertInstanceOf(
            AnonToken::class,
            $token,
        );
    }

    public function test_assume_is_denied_without_the_proxy_grant(): void
    {
        $this->accessControl
            ->method('mayUseControl')
            ->willReturn(false);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::AUTHORIZATION_DENIED);

        $this->subject->assume(
            $this->boundToken,
            AuthzId::fromString('dn:' . self::PROXIED_DN),
        );
    }

    public function test_assume_is_denied_when_the_target_is_not_found(): void
    {
        $this->accessControl
            ->method('mayUseControl')
            ->willReturn(true);
        $this->backend
            ->method('get')
            ->willReturn(null);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::AUTHORIZATION_DENIED);

        $this->subject->assume(
            $this->boundToken,
            AuthzId::fromString('dn:' . self::PROXIED_DN),
        );
    }

    public function test_assume_is_denied_when_the_target_is_the_manager_even_with_every_grant(): void
    {
        $this->accessControl
            ->method('mayUseControl')
            ->willReturn(true);
        $this->accessControl
            ->expects(self::never())
            ->method('authorizeControl');
        $this->backend
            ->method('get')
            ->willReturn(new Entry(ConfigDn::Manager->dn()));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::AUTHORIZATION_DENIED);

        $this->subject->assume(
            $this->boundToken,
            AuthzId::fromString('dn:' . ConfigDn::Manager->value),
        );
    }

    #[DataProvider('nodeProxyProvider')]
    public function test_a_node_may_not_act_as_another_identity_even_with_every_grant(string $authzId): void
    {
        $this->accessControl
            ->method('mayUseControl')
            ->willReturn(true);
        $this->backend
            ->method('get')
            ->willReturn(new Entry(new Dn(self::PROXIED_DN)));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::AUTHORIZATION_DENIED);

        $this->subject->assume(
            NodeFixture::token(NodeFixture::entry()),
            AuthzId::fromString($authzId),
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function nodeProxyProvider(): iterable
    {
        yield 'another entry' => ['dn:' . self::PROXIED_DN];
        yield 'anonymous' => [''];
    }

    public function test_a_node_naming_itself_needs_no_proxy_grant(): void
    {
        $node = NodeFixture::token(NodeFixture::entry());

        self::assertSame(
            $node,
            $this->subject->assume(
                $node,
                AuthzId::fromString('dn:cn=edge1,' . ConfigDn::Nodes->value),
            ),
        );
    }

    public function test_assume_is_denied_when_the_target_is_not_authorized(): void
    {
        $this->accessControl
            ->method('mayUseControl')
            ->willReturn(true);
        $this->backend
            ->method('get')
            ->willReturn(new Entry(new Dn(self::PROXIED_DN)));
        $this->accessControl
            ->method('authorizeControl')
            ->willThrowException(new OperationException(
                'Insufficient access rights.',
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            ));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::AUTHORIZATION_DENIED);

        $this->subject->assume(
            $this->boundToken,
            AuthzId::fromString('dn:' . self::PROXIED_DN),
        );
    }

    public function test_assume_answers_a_target_outside_the_grant_alike_whatever_state_it_holds(): void
    {
        $this->accessControl
            ->method('mayUseControl')
            ->willReturn(true);
        $this->backend
            ->method('get')
            ->willReturn(Entry::fromArray(
                self::PROXIED_DN,
                [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => 'not-a-time'],
            ));
        $this->accessControl
            ->method('authorizeControl')
            ->willThrowException(new OperationException(
                'Insufficient access rights.',
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            ));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::AUTHORIZATION_DENIED);

        $this->subject->assume(
            $this->boundToken,
            AuthzId::fromString('dn:' . self::PROXIED_DN),
        );
    }

    public function test_resolve_and_assume_skip_oversized_dn_authz_ids_without_querying_backend(): void
    {
        $oversized = 'dn:cn=' . str_repeat(
            'a',
            Dn::MAX_LENGTH,
        ) . ',dc=example,dc=com';
        $this->backend
            ->expects(self::never())
            ->method('get');

        self::assertNull($this->subject->resolve(AuthzId::fromString($oversized)));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::AUTHORIZATION_DENIED);

        $this->subject->assume(
            $this->boundToken,
            AuthzId::fromString($oversized),
        );
    }

    private function assertDeniedByRule(
        string $authzId,
        ?string $rule,
    ): void {
        try {
            $this->subject->assume(
                $this->boundToken,
                AuthzId::fromString($authzId),
            );
            self::fail('The identity should have been denied.');
        } catch (OperationException $e) {
            self::assertSame(
                'Proxied authorization denied.',
                $e->getMessage(),
            );
        }
        self::assertSame(
            [$rule],
            $this->logger->valuesOf(
                ServerEvent::ProxyAuthorizationDenied,
                EventContext::RULE,
            ),
        );
    }

    private function subjectGatedBy(CredentialPolicyGateInterface $gate): AuthzIdResolver
    {
        return new AuthzIdResolver(
            new ProxyGrant(
                $this->accessControl,
                new ManagerElevation(),
            ),
            $this->backend,
            $this->identityResolver,
            new AttributeTypeSpelling(SchemaResource::Core->load()),
            new EventLogger(null),
            $gate,
            ProxyTargetPolicyFixture::policy(),
        );
    }
}
