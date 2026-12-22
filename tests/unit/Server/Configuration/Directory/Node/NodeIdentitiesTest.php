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
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeIdentities;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\Logging\NodeRefusedReason;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

final class NodeIdentitiesTest extends TestCase
{
    private ReadEntryInterface&Stub $entries;

    private NodeIdentities $subject;

    protected function setUp(): void
    {
        $this->entries = $this->createStub(ReadEntryInterface::class);
        $this->subject = NodeFixture::identities(
            $this->entries,
            FrozenClock::fromString('2026-05-20T12:00:00Z'),
        );
    }

    #[DataProvider('unusableStateProvider')]
    public function test_it_refuses_a_node_its_own_entry_refuses_with_the_state(
        string $attribute,
        string $value,
        NodeRefusedReason $reason,
    ): void {
        $this->storing(NodeFixture::entry()->set(
            $attribute,
            $value,
        ));

        self::assertSame(
            $reason,
            $this->refusalFor(self::nodeDn()),
        );
    }

    /**
     * @return iterable<string, array{string, string, NodeRefusedReason}>
     */
    public static function unusableStateProvider(): iterable
    {
        yield 'disabled' => [
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
            NodeRefusedReason::Disabled,
        ];
        yield 'not yet valid' => [
            PasswordPolicyOid::NAME_PWD_START_TIME,
            '20270101000000Z',
            NodeRefusedReason::NotYetValid,
        ];
        yield 'no longer valid' => [
            PasswordPolicyOid::NAME_PWD_END_TIME,
            '20260101000000Z',
            NodeRefusedReason::NoLongerValid,
        ];
        yield 'an unreadable disable' => [
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            'not-a-time',
            NodeRefusedReason::Disabled,
        ];
    }

    public function test_it_finds_a_node_holding_an_unreadable_value_the_decision_ignores(): void
    {
        $this->storing(NodeFixture::entry()->set(
            PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
            'not-a-time',
        ));

        self::assertSame(
            'edge1',
            $this->subject->find(self::nodeDn())->id->toString(),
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
