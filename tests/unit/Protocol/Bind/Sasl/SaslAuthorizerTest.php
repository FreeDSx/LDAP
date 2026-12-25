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
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Authorization\AuthzIdResolver;
use FreeDSx\Ldap\Protocol\Authorization\ProxyGrant;
use FreeDSx\Ldap\Protocol\Bind\Sasl\SaslAuthorizer;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NoCredentialPolicyGate;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\ManagerElevation;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\NodeElevation;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeBindMechanismRecorder;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\ManagerToken;
use FreeDSx\Ldap\Server\Token\NodeToken;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\SaslContext;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Protocol\ProxyTargetPolicyFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

final class SaslAuthorizerTest extends TestCase
{
    private const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

    private const ALICE_DN = 'cn=alice,dc=foo,dc=bar';

    private const NODE_DN = 'cn=edge1,' . ConfigDn::Nodes->value;

    private AccessControlInterface&MockObject $accessControl;

    private ReadBackendInterface&MockObject $backend;

    private SaslAuthorizer $subject;

    private BindToken $authenticated;

    protected function setUp(): void
    {
        $this->accessControl = $this->createMock(AccessControlInterface::class);
        $this->backend = $this->createMock(ReadBackendInterface::class);
        $entries = $this->createStub(ReadEntryInterface::class);
        $entries
            ->method('find')
            ->willReturn(NodeEntry::build(
                new NodeId('edge1'),
                NodeRole::ReadOnly,
            )->set(
                'entryUUID',
                'f81d4fae-7dec-11d0-a765-00a0c91e6bf6',
            ));
        $spelling = new AttributeTypeSpelling(SchemaResource::Core->load());
        $this->subject = new SaslAuthorizer(
            new AuthzIdResolver(
                new ProxyGrant(
                    $this->accessControl,
                    new ManagerElevation(),
                ),
                $this->backend,
                $this->createMock(BindNameResolverInterface::class),
                $spelling,
                new EventLogger(null),
                new NoCredentialPolicyGate(),
                ProxyTargetPolicyFixture::policy(),
            ),
            new NodeElevation(
                NodeFixture::identities($entries),
                $spelling,
                NodeFixture::admission(),
                new NodeBindMechanismRecorder($this->createStub(WriteHandlerInterface::class)),
            ),
        );
        $this->authenticated = BindToken::fromSasl(
            self::ADMIN_DN,
            new Dn(self::ADMIN_DN),
        );
    }

    /**
     * @return array<string, array{?string}>
     */
    public static function selfAuthzIdProvider(): array
    {
        return [
            'absent' => [null],
            'empty' => [''],
            'the authentication identity as sent' => [self::ADMIN_DN],
            'the authentication identity by dn' => ['dn:' . self::ADMIN_DN],
        ];
    }

    #[DataProvider('selfAuthzIdProvider')]
    public function test_it_binds_as_the_authenticated_identity_when_no_other_is_asked_for(?string $authzId): void
    {
        $this->accessControl
            ->expects(self::never())
            ->method('mayUseControl');

        self::assertSame(
            $this->authenticated,
            $this->subject->authorize(
                $this->contextWith($authzId),
                $this->authenticated,
                MechanismName::PLAIN,
            ),
        );
    }

    public function test_it_binds_as_the_assumed_identity_with_the_proxy_grant(): void
    {
        $this->accessControl
            ->method('mayUseControl')
            ->willReturn(true);
        $this->backend
            ->method('get')
            ->willReturn(new Entry(new Dn(self::ALICE_DN)));

        $token = $this->subject->authorize(
            $this->contextWith('dn:' . self::ALICE_DN),
            $this->authenticated,
            MechanismName::PLAIN,
        );

        self::assertSame(
            [self::ALICE_DN, self::ADMIN_DN],
            [$token->getResolvedDn()->toString(), $token->getAuthorizingDn()?->toString()],
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function refusedAuthzIdProvider(): array
    {
        return [
            'another identity without the grant' => ['dn:' . self::ALICE_DN],
            'a malformed authzid' => ['bogus'],
        ];
    }

    #[DataProvider('refusedAuthzIdProvider')]
    public function test_a_refused_authz_id_answers_as_invalid_credentials(string $authzId): void
    {
        $this->accessControl
            ->method('mayUseControl')
            ->willReturn(false);

        try {
            $this->subject->authorize(
                $this->contextWith($authzId),
                $this->authenticated,
                MechanismName::PLAIN,
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.'],
                [$e->getCode(), $e->getMessage()],
            );
        }
    }

    public function test_an_identity_that_authenticated_as_the_manager_binds_as_the_privileged_manager(): void
    {
        self::assertInstanceOf(
            ManagerToken::class,
            $this->subject->authorize(
                $this->contextWith(null),
                BindToken::fromSasl(
                    ConfigDn::Manager->value,
                    ConfigDn::Manager->dn(),
                ),
                MechanismName::PLAIN,
            ),
        );
    }

    public function test_acting_as_the_manager_is_refused_even_with_the_proxy_grant(): void
    {
        $this->accessControl
            ->method('mayUseControl')
            ->willReturn(true);
        $this->backend
            ->method('get')
            ->willReturn(new Entry(ConfigDn::Manager->dn()));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject->authorize(
            $this->contextWith('dn:' . ConfigDn::Manager->value),
            $this->authenticated,
            MechanismName::PLAIN,
        );
    }

    public function test_an_identity_that_authenticated_as_a_node_binds_as_that_node(): void
    {
        self::assertInstanceOf(
            NodeToken::class,
            $this->subject->authorize(
                $this->contextWith(null),
                BindToken::fromSasl(
                    self::NODE_DN,
                    new Dn(self::NODE_DN),
                ),
                MechanismName::PLAIN,
            ),
        );
    }

    public function test_a_node_acting_as_another_identity_is_refused_even_with_the_proxy_grant(): void
    {
        $this->accessControl
            ->method('mayUseControl')
            ->willReturn(true);
        $this->backend
            ->method('get')
            ->willReturn(new Entry(new Dn(self::ALICE_DN)));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject->authorize(
            $this->contextWith('dn:' . self::ALICE_DN),
            BindToken::fromSasl(
                self::NODE_DN,
                new Dn(self::NODE_DN),
            ),
            MechanismName::PLAIN,
        );
    }

    public function test_acting_as_a_disabled_account_is_refused_even_with_the_proxy_grant(): void
    {
        $this->accessControl
            ->method('mayUseControl')
            ->willReturn(true);
        $this->backend
            ->method('get')
            ->willReturn(Entry::fromArray(
                self::ALICE_DN,
                [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
            ));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject->authorize(
            $this->contextWith('dn:' . self::ALICE_DN),
            $this->authenticated,
            MechanismName::PLAIN,
        );
    }

    private function contextWith(?string $authzId): SaslContext
    {
        return (new SaslContext())->set(
            SaslContext::AUTHZID,
            $authzId,
        );
    }
}
