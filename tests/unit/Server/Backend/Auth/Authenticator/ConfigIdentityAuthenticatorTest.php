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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Auth\Authenticator;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\ConfigIdentityAuthenticator;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\ManagerElevation;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\NodeElevation;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Backend\Auth\SaslIdentity;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeBindMechanismRecorder;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\ManagerToken;
use FreeDSx\Ldap\Server\Token\NodeToken;
use FreeDSx\Sasl\Mechanism\MechanismName;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

final class ConfigIdentityAuthenticatorTest extends TestCase
{
    private const MANAGER_DN = ConfigDn::Manager->value;

    private const NODE_DN = 'cn=edge1,' . ConfigDn::Nodes->value;

    private PasswordAuthenticatableInterface&MockObject $custom;

    private PasswordAuthenticatableInterface&MockObject $stored;

    private ConfigIdentityAuthenticator $subject;

    protected function setUp(): void
    {
        $this->custom = $this->createMock(PasswordAuthenticatableInterface::class);
        $this->stored = $this->createMock(PasswordAuthenticatableInterface::class);
        $this->subject = $this->authenticator(
            $this->stored,
            $this->custom,
        );
    }

    public function test_a_bind_as_the_manager_is_checked_against_its_stored_entry_alone(): void
    {
        $this->custom
            ->expects(self::never())
            ->method('authenticate');
        $this->stored
            ->method('authenticate')
            ->willReturn(BindToken::fromDn(self::MANAGER_DN));

        self::assertInstanceOf(
            ManagerToken::class,
            $this->subject->authenticate(
                self::MANAGER_DN,
                'secret',
            ),
        );
    }

    public function test_a_bind_as_a_node_is_checked_against_its_stored_entry_alone(): void
    {
        $this->custom
            ->expects(self::never())
            ->method('authenticate');
        $this->stored
            ->method('authenticate')
            ->willReturn(BindToken::fromDn(self::NODE_DN));

        self::assertInstanceOf(
            NodeToken::class,
            $this->subject->authenticate(
                'commonName=edge1,' . ConfigDn::Nodes->value,
                'secret',
            ),
        );
    }

    public function test_another_authenticator_naming_the_manager_is_refused(): void
    {
        $this->custom
            ->method('authenticate')
            ->willReturn(BindToken::fromDn(self::MANAGER_DN));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject->authenticate(
            'uid=someone',
            'secret',
        );
    }

    public function test_another_authenticator_naming_a_node_in_another_spelling_is_refused(): void
    {
        $this->custom
            ->method('authenticate')
            ->willReturn(BindToken::fromDn('commonName=edge1,commonName=nodes,cn=shared'));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject->authenticate(
            'uid=someone',
            'secret',
        );
    }

    public function test_any_other_identity_is_left_to_the_configured_authenticator(): void
    {
        $token = BindToken::fromDn('cn=user,dc=foo,dc=bar');
        $this->custom
            ->method('authenticate')
            ->willReturn($token);

        self::assertSame(
            $token,
            $this->subject->authenticate(
                'cn=user,dc=foo,dc=bar',
                'secret',
            ),
        );
    }

    public function test_a_sasl_identity_for_the_manager_comes_from_its_stored_entry_alone(): void
    {
        $identity = new SaslIdentity(
            ['secret'],
            new Dn(self::MANAGER_DN),
        );
        $this->custom
            ->expects(self::never())
            ->method('getSaslIdentity');
        $this->stored
            ->method('getSaslIdentity')
            ->willReturn($identity);

        self::assertSame(
            $identity,
            $this->subject->getSaslIdentity(
                self::MANAGER_DN,
                MechanismName::PLAIN,
            ),
        );
    }

    public function test_a_sasl_identity_for_a_node_comes_from_its_stored_entry_alone(): void
    {
        $identity = new SaslIdentity(
            ['secret'],
            new Dn(self::NODE_DN),
        );
        $this->custom
            ->expects(self::never())
            ->method('getSaslIdentity');
        $this->stored
            ->method('getSaslIdentity')
            ->willReturn($identity);

        self::assertSame(
            $identity,
            $this->subject->getSaslIdentity(
                self::NODE_DN,
                MechanismName::PLAIN,
            ),
        );
    }

    public function test_scram_names_no_account_by_dn_other_than_the_manager_or_a_node(): void
    {
        $this->custom
            ->expects(self::never())
            ->method('getSaslIdentity');

        self::assertNull($this->subject->getSaslIdentity(
            'uid=someone,dc=example,dc=com',
            MechanismName::SCRAM_SHA256,
        ));
    }

    public function test_a_sasl_mechanism_other_than_scram_still_names_an_account_by_dn(): void
    {
        $identity = new SaslIdentity(
            ['secret'],
            new Dn('uid=someone,dc=example,dc=com'),
        );
        $this->custom
            ->method('getSaslIdentity')
            ->willReturn($identity);

        self::assertSame(
            $identity,
            $this->subject->getSaslIdentity(
                'uid=someone,dc=example,dc=com',
                MechanismName::PLAIN,
            ),
        );
    }

    public function test_a_sasl_identity_another_authenticator_gives_the_manager_is_refused(): void
    {
        $this->custom
            ->method('getSaslIdentity')
            ->willReturn(new SaslIdentity(
                ['secret'],
                new Dn(self::MANAGER_DN),
            ));

        self::assertNull($this->subject->getSaslIdentity(
            'someone',
            MechanismName::PLAIN,
        ));
    }

    public function test_a_sasl_identity_another_authenticator_gives_a_node_is_refused(): void
    {
        $this->custom
            ->method('getSaslIdentity')
            ->willReturn(new SaslIdentity(
                ['secret'],
                new Dn(self::NODE_DN),
            ));

        self::assertNull($this->subject->getSaslIdentity(
            'someone',
            MechanismName::PLAIN,
        ));
    }

    public function test_with_no_other_authenticator_the_manager_spelled_any_way_is_elevated(): void
    {
        $stored = $this->createMock(PasswordAuthenticatableInterface::class);
        $stored
            ->method('authenticate')
            ->willReturn(BindToken::fromDn(self::MANAGER_DN));

        self::assertInstanceOf(
            ManagerToken::class,
            $this->authenticator(
                $stored,
                null,
            )->authenticate(
                'commonName=manager,cn=config',
                'secret',
            ),
        );
    }

    public function test_with_no_other_authenticator_a_name_resolving_to_a_node_is_that_node(): void
    {
        $stored = $this->createMock(PasswordAuthenticatableInterface::class);
        $stored
            ->method('authenticate')
            ->willReturn(BindToken::fromDn(self::NODE_DN));

        self::assertInstanceOf(
            NodeToken::class,
            $this->authenticator(
                $stored,
                null,
            )->authenticate(
                'edge1',
                'secret',
            ),
        );
    }

    public function test_a_replica_refuses_a_bind_as_a_node_before_checking_its_password(): void
    {
        $this->stored
            ->expects(self::never())
            ->method('authenticate');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->authenticator(
            $this->stored,
            null,
            isReplica: true,
        )->authenticate(
            self::NODE_DN,
            'secret',
        );
    }

    public function test_a_bind_as_a_node_over_an_unprotected_connection_is_refused_before_checking_its_password(): void
    {
        $this->stored
            ->expects(self::never())
            ->method('authenticate');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->authenticator(
            $this->stored,
            null,
            isProtected: false,
        )->authenticate(
            self::NODE_DN,
            'secret',
        );
    }

    private function authenticator(
        PasswordAuthenticatableInterface $stored,
        ?PasswordAuthenticatableInterface $custom,
        bool $isReplica = false,
        bool $isProtected = true,
    ): ConfigIdentityAuthenticator {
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

        return new ConfigIdentityAuthenticator(
            $stored,
            $custom,
            new ManagerElevation(),
            new NodeElevation(
                NodeFixture::identities($entries),
                new AttributeTypeSpelling(SchemaResource::Core->load()),
                NodeFixture::admission(
                    $isReplica,
                    $isProtected,
                ),
                new NodeBindMechanismRecorder($this->createStub(WriteHandlerInterface::class)),
            ),
        );
    }
}
