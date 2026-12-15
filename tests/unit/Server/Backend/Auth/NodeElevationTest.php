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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Auth;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialHashFloor;
use FreeDSx\Ldap\Server\Backend\Auth\NodeElevation;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Config\PasswordHashLimits;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeIdentities;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\NodeRefusedReason;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\NodeToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

final class NodeElevationTest extends TestCase
{
    private const NODE_DN = 'cn=edge1,' . ConfigDn::Nodes->value;

    private ReadEntryInterface&Stub $entries;

    private RecordingLogger $logger;

    private NodeElevation $subject;

    protected function setUp(): void
    {
        $this->entries = $this->createStub(ReadEntryInterface::class);
        $this->logger = new RecordingLogger();
        $this->subject = $this->elevation();
    }

    public function test_a_node_with_a_password_hashed_below_the_minimum_cost_is_refused_and_logged(): void
    {
        $this->storing(NodeFixture::entry(
            'edge1',
            NodeRole::ReadOnly,
            NodeFixture::UUID,
            NodeFixture::PASSWORD_HASH,
            NodeFixture::BELOW_FLOOR_PASSWORD_HASH,
        ));

        try {
            $this->subject->elevate(BindToken::fromDn(self::NODE_DN));
            self::fail('The node was not refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        }
        self::assertSame(
            [NodeRefusedReason::BelowFloor->value],
            $this->logger->valuesOf(
                ServerEvent::NodeRefused,
                EventContext::REASON,
            ),
        );
    }

    public function test_a_replica_refuses_a_registered_node_and_logs_why(): void
    {
        $this->storing(NodeFixture::entry());
        $subject = $this->elevation(isReplica: true);

        try {
            $subject->elevate(BindToken::fromDn(self::NODE_DN));
            self::fail('The node was not refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        }
        self::assertSame(
            [NodeRefusedReason::OnReplica->value],
            $this->logger->valuesOf(
                ServerEvent::NodeRefused,
                EventContext::REASON,
            ),
        );
    }

    public function test_a_node_authenticated_over_an_unprotected_connection_is_refused_and_logged(): void
    {
        $this->storing(NodeFixture::entry());
        $subject = $this->elevation(isProtected: false);

        try {
            $subject->elevate(BindToken::fromDn(self::NODE_DN));
            self::fail('The node was not refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        }
        self::assertSame(
            [NodeRefusedReason::Unprotected->value],
            $this->logger->valuesOf(
                ServerEvent::NodeRefused,
                EventContext::REASON,
            ),
        );
    }

    public function test_a_node_name_over_an_unprotected_connection_is_refused_before_its_password_is_checked(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->elevation(isProtected: false)->assertAdmitsName(self::NODE_DN);
    }

    public function test_a_name_that_is_no_node_is_admitted_over_an_unprotected_connection(): void
    {
        $this->expectNotToPerformAssertions();

        $this->elevation(isProtected: false)->assertAdmitsName('cn=user,dc=foo,dc=bar');
    }

    public function test_an_identity_that_authenticated_as_a_node_is_that_node(): void
    {
        $this->storing(NodeFixture::entry(
            'edge1',
            NodeRole::ReadOnly,
        ));

        $token = $this->subject->elevate(BindToken::fromDn(self::NODE_DN));

        self::assertInstanceOf(
            NodeToken::class,
            $token,
        );
        self::assertSame(
            [
                'edge1',
                NodeRole::ReadOnly,
            ],
            [
                $token->getNode()->id->toString(),
                $token->getNode()->role,
            ],
        );
    }

    public function test_a_node_whose_entry_is_gone_is_refused_as_invalid_credentials(): void
    {
        $this->storing(null);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject->elevate(BindToken::fromDn(self::NODE_DN));
    }

    public function test_an_identity_acting_for_a_node_is_not_that_node(): void
    {
        $this->storing(NodeFixture::entry());
        $token = BindToken::fromDn(
            self::NODE_DN,
            3,
            new Dn('cn=user,dc=foo,dc=bar'),
        );

        self::assertSame(
            $token,
            $this->subject->elevate($token),
        );
    }

    public function test_any_other_identity_is_left_as_it_is(): void
    {
        $token = BindToken::fromDn('cn=user,dc=foo,dc=bar');

        self::assertSame(
            $token,
            $this->subject->elevate($token),
        );
    }

    #[DataProvider('nodeNameProvider')]
    public function test_it_recognizes_a_node_name_in_any_spelling(
        string $name,
        bool $isNode,
    ): void {
        self::assertSame(
            $isNode,
            $this->subject->isNodeName($name),
        );
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function nodeNameProvider(): iterable
    {
        yield 'a node' => [
            self::NODE_DN,
            true,
        ];
        yield 'a node spelled with another type name' => [
            'commonName=edge1,commonName=nodes,cn=shared',
            true,
        ];
        yield 'the container' => [
            ConfigDn::Nodes->value,
            false,
        ];
        yield 'beneath a node' => [
            'cn=x,' . self::NODE_DN,
            false,
        ];
        yield 'not a DN' => [
            'edge1',
            false,
        ];
    }

    private function elevation(
        bool $isReplica = false,
        bool $isProtected = true,
    ): NodeElevation {
        return new NodeElevation(
            new NodeIdentities(
                $this->entries,
                new CredentialHashFloor(new PasswordHashLimits()),
            ),
            new AttributeTypeSpelling(SchemaResource::Core->load()),
            NodeFixture::admission(
                $isReplica,
                $isProtected,
            ),
            new EventLogger(
                $this->logger,
                EventLogPolicy::default(),
            ),
        );
    }

    private function storing(?Entry $entry): void
    {
        $this->entries
            ->method('find')
            ->willReturn($entry);
    }
}
