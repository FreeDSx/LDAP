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

namespace Tests\Unit\FreeDSx\Ldap\Server\AccessControl\Policy;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AccessDeniedException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\BackendAwareInterface;
use FreeDSx\Ldap\Server\AccessControl\Policy\ReservedContextAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Rule\EntrylessRight;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

final class ReservedContextAccessControlTest extends TestCase
{
    private AccessControlInterface&MockObject $inner;

    private ReservedContextAccessControl $subject;

    protected function setUp(): void
    {
        $this->inner = $this->createMock(AccessControlInterface::class);
        $this->subject = new ReservedContextAccessControl(
            $this->inner,
            NamingContextRegistry::forServer(),
        );
    }

    public function test_an_operation_within_a_reserved_context_is_refused_without_reaching_the_inner_policy(): void
    {
        $this->inner
            ->expects(self::never())
            ->method('authorizeOperation');

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->authorizeOperation(
            OperationType::Search,
            BindToken::fromDn('cn=user,dc=foo,dc=bar'),
            new Dn('cn=server,cn=config'),
        );
    }

    public function test_a_refusal_within_a_reserved_context_is_named_as_built_in(): void
    {
        try {
            $this->subject->authorizeOperation(
                OperationType::Search,
                BindToken::fromDn('cn=user,dc=foo,dc=bar'),
                new Dn('cn=server,cn=config'),
            );
            self::fail('The search should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                'built-in:server-owned-entries',
                AccessDeniedException::ruleBehind($e),
            );
        }
    }

    public function test_the_rule_behind_a_right_comes_from_the_inner_policy(): void
    {
        $token = BindToken::fromDn('cn=user,dc=foo,dc=bar');
        $this->inner
            ->method('ruleBehind')
            ->with(
                EntrylessRight::Control,
                $token,
                Control::OID_PROXY_AUTHORIZATION,
            )
            ->willReturn('no proxies');

        self::assertSame(
            'no proxies',
            $this->subject->ruleBehind(
                EntrylessRight::Control,
                $token,
                Control::OID_PROXY_AUTHORIZATION,
            ),
        );
    }

    public function test_a_modify_within_a_reserved_context_is_refused_without_reaching_the_inner_policy(): void
    {
        $this->inner
            ->expects(self::never())
            ->method('authorizeModify');

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->authorizeModify(
            BindToken::fromDn('cn=user,dc=foo,dc=bar'),
            new Dn('cn=server,cn=config'),
            ['description'],
        );
    }

    public function test_a_modify_outside_a_reserved_context_is_delegated(): void
    {
        $token = BindToken::fromDn('cn=user,dc=foo,dc=bar');
        $dn = new Dn('cn=user,dc=foo,dc=bar');

        $this->inner
            ->expects(self::once())
            ->method('authorizeModify')
            ->with(
                $token,
                $dn,
                ['description'],
            );

        $this->subject->authorizeModify(
            $token,
            $dn,
            ['description'],
        );
    }

    public function test_an_operation_outside_a_reserved_context_is_delegated(): void
    {
        $token = BindToken::fromDn('cn=user,dc=foo,dc=bar');
        $dn = new Dn('cn=user,dc=foo,dc=bar');

        $this->inner
            ->expects(self::once())
            ->method('authorizeOperation')
            ->with(
                OperationType::Search,
                $token,
                $dn,
            );

        $this->subject->authorizeOperation(
            OperationType::Search,
            $token,
            $dn,
        );
    }

    #[DataProvider('sharedConfigurationDNs')]
    public function test_a_node_sees_the_shared_configuration_whatever_the_inner_policy_says(string $dn): void
    {
        $this->inner
            ->expects(self::never())
            ->method('isEntryVisible');

        self::assertTrue($this->subject->isEntryVisible(
            NodeFixture::token(NodeFixture::entry()),
            new Entry(new Dn($dn)),
        ));
    }

    #[DataProvider('nodeLocalDNs')]
    public function test_a_node_does_not_see_the_configuration_a_server_keeps_for_itself(string $dn): void
    {
        self::assertFalse($this->subject->isEntryVisible(
            NodeFixture::token(NodeFixture::entry()),
            new Entry(new Dn($dn)),
        ));
    }

    public function test_an_identity_other_than_a_node_does_not_see_the_shared_configuration(): void
    {
        $this->inner
            ->method('isEntryVisible')
            ->willReturn(true);

        self::assertFalse($this->subject->isEntryVisible(
            BindToken::fromDn('cn=user,dc=foo,dc=bar'),
            new Entry(ConfigDn::Limits->dn()),
        ));
    }

    public function test_the_visibility_of_user_data_is_delegated(): void
    {
        $this->inner
            ->expects(self::once())
            ->method('isEntryVisible')
            ->willReturn(false);

        self::assertFalse($this->subject->isEntryVisible(
            NodeFixture::token(NodeFixture::entry()),
            new Entry(new Dn('cn=user,dc=foo,dc=bar')),
        ));
    }

    public function test_a_node_may_sync_the_shared_configuration_whatever_the_inner_policy_says(): void
    {
        $this->inner
            ->expects(self::never())
            ->method('authorizeControl');

        $this->subject->authorizeControl(
            NodeFixture::token(NodeFixture::entry()),
            ConfigDn::Shared->dn(),
            Control::OID_SYNC_REQUEST,
        );
    }

    #[DataProvider('delegatedControls')]
    public function test_any_other_control_authorization_is_delegated(
        TokenInterface $token,
        string $dn,
        string $oid,
    ): void {
        $this->inner
            ->expects(self::once())
            ->method('authorizeControl');

        $this->subject->authorizeControl(
            $token,
            new Dn($dn),
            $oid,
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function sharedConfigurationDNs(): iterable
    {
        yield 'the shared subtree' => [ConfigDn::Shared->value];
        yield 'a section' => [ConfigDn::Limits->value];
        yield 'a registered node' => ['cn=edge2,' . ConfigDn::Nodes->value];
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function nodeLocalDNs(): iterable
    {
        yield 'the configuration root' => [ConfigDn::Root->value];
        yield 'the manager' => [ConfigDn::Manager->value];
        yield 'a system policy' => [ConfigDn::NodePolicy->value];
    }

    /**
     * @return iterable<string, array{TokenInterface, string, string}>
     */
    public static function delegatedControls(): iterable
    {
        yield 'a sync of user data by a node' => [
            NodeFixture::token(NodeFixture::entry()),
            'dc=foo,dc=bar',
            Control::OID_SYNC_REQUEST,
        ];
        yield 'a sync of the shared configuration by another identity' => [
            BindToken::fromDn('cn=user,dc=foo,dc=bar'),
            ConfigDn::Shared->value,
            Control::OID_SYNC_REQUEST,
        ];
        yield 'another control on the shared configuration by a node' => [
            NodeFixture::token(NodeFixture::entry()),
            ConfigDn::Shared->value,
            Control::OID_SUBTREE_DELETE,
        ];
    }

    public function test_the_backend_is_forwarded_to_the_inner_policy(): void
    {
        $backend = $this->createMock(ReadBackendInterface::class);
        $inner = $this->createMockForIntersectionOfInterfaces([
            AccessControlInterface::class,
            BackendAwareInterface::class,
        ]);
        $inner
            ->expects(self::once())
            ->method('setBackend')
            ->with($backend);

        $subject = new ReservedContextAccessControl(
            $inner,
            NamingContextRegistry::forServer(),
        );
        $subject->setBackend($backend);
    }
}
