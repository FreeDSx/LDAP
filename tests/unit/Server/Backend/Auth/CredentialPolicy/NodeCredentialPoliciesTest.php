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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\CredentialPolicyUnavailableException;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyReason;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NodeCredentialPolicies;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class NodeCredentialPoliciesTest extends TestCase
{
    private const ID = 'edge1';

    public function test_the_policy_is_read_from_the_nodes_entry(): void
    {
        $entry = NodeEntry::build(
            new NodeId(self::ID),
            NodeRole::ReadOnly,
        )->set(
            NodeEntry::ATTRIBUTE_DENY_GROUP,
            'cn=admins,dc=foo,dc=bar',
        );

        self::assertSame(
            ['cn=admins,dc=foo,dc=bar'],
            array_map(
                static fn($dn): string => $dn->toString(),
                $this->subject($entry)->read(new NodeId(self::ID))->denyGroups,
            ),
        );
    }

    public function test_a_missing_node_entry_cannot_be_read(): void
    {
        $this->assertUnavailable(
            CredentialPolicyReason::OwnNodeMissing,
            $this->subject(null),
        );
    }

    public function test_a_storage_failure_cannot_be_read(): void
    {
        $entries = $this->createStub(ReadEntryInterface::class);
        $entries
            ->method('find')
            ->willThrowException(new RuntimeException('The read failed.'));

        $this->assertUnavailable(
            CredentialPolicyReason::PolicyUnreadable,
            $this->subjectReading($entries),
        );
    }

    private function assertUnavailable(
        CredentialPolicyReason $reason,
        NodeCredentialPolicies $subject,
    ): void {
        try {
            $subject->read(new NodeId(self::ID));
        } catch (CredentialPolicyUnavailableException $e) {
            self::assertSame(
                $reason,
                $e->reason,
            );

            return;
        }

        self::fail('The policy was read.');
    }

    private function subject(?Entry $entry): NodeCredentialPolicies
    {
        $entries = $this->createStub(ReadEntryInterface::class);
        $entries
            ->method('find')
            ->willReturn($entry);

        return $this->subjectReading($entries);
    }

    private function subjectReading(ReadEntryInterface $entries): NodeCredentialPolicies
    {
        $schema = TestServerOptions::defaults()->getSchema();

        return new NodeCredentialPolicies(
            $entries,
            $schema,
            new AttributeTypeSpelling($schema),
        );
    }
}
