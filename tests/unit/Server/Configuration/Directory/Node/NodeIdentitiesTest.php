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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Node;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\NodeRefusedException;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialHashFloor;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Config\PasswordHashLimits;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeIdentities;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\Logging\NodeRefusedReason;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

final class NodeIdentitiesTest extends TestCase
{
    private ReadEntryInterface&Stub $entries;

    private NodeIdentities $subject;

    protected function setUp(): void
    {
        $this->entries = $this->createStub(ReadEntryInterface::class);
        $this->subject = new NodeIdentities(
            $this->entries,
            new CredentialHashFloor(new PasswordHashLimits()),
        );
    }

    public function test_it_finds_a_node_whose_passwords_meet_the_minimum_cost(): void
    {
        $this->storing(NodeFixture::entry(
            'edge1',
            NodeRole::ReadOnly,
            NodeFixture::UUID,
            NodeFixture::PASSWORD_HASH,
            NodeFixture::OTHER_PASSWORD_HASH,
        ));

        self::assertSame(
            'edge1',
            $this->subject->find(self::nodeDn())->id->toString(),
        );
    }

    public function test_it_refuses_a_node_holding_a_password_below_the_minimum_cost(): void
    {
        $this->storing(NodeFixture::entry(
            'edge1',
            NodeRole::ReadOnly,
            NodeFixture::UUID,
            NodeFixture::PASSWORD_HASH,
            NodeFixture::BELOW_FLOOR_PASSWORD_HASH,
        ));

        self::assertSame(
            NodeRefusedReason::BelowFloor,
            $this->refusalFor(self::nodeDn()),
        );
    }

    public function test_it_checks_a_password_stored_under_an_option(): void
    {
        $this->storing(NodeFixture::entry()->set(
            'userPassword;x-old',
            NodeFixture::BELOW_FLOOR_PASSWORD_HASH,
        ));

        self::assertSame(
            NodeRefusedReason::BelowFloor,
            $this->refusalFor(self::nodeDn()),
        );
    }

    public function test_it_refuses_a_node_whose_entry_is_gone_as_removed(): void
    {
        $this->storing(null);

        self::assertSame(
            NodeRefusedReason::Removed,
            $this->refusalFor(self::nodeDn()),
        );
    }

    public function test_it_refuses_a_dn_outside_the_registry_as_removed(): void
    {
        $this->storing(NodeFixture::entry());

        self::assertSame(
            NodeRefusedReason::Removed,
            $this->refusalFor(new Dn('cn=edge1,dc=foo,dc=bar')),
        );
    }

    private function refusalFor(Dn $dn): ?NodeRefusedReason
    {
        try {
            $this->subject->find($dn);
        } catch (NodeRefusedException $e) {
            return $e->reason;
        }

        return null;
    }

    private static function nodeDn(): Dn
    {
        return new Dn('cn=edge1,' . ConfigDn::Nodes->value);
    }

    private function storing(?Entry $entry): void
    {
        $this->entries
            ->method('find')
            ->willReturn($entry);
    }
}
