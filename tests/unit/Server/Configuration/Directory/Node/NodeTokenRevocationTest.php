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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeIdentities;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeTokenRevocation;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

final class NodeTokenRevocationTest extends TestCase
{
    private ReadEntryInterface&MockObject $entries;

    private RecordingLogger $logger;

    private NodeTokenRevocation $subject;

    protected function setUp(): void
    {
        $this->entries = $this->createMock(ReadEntryInterface::class);
        $this->logger = new RecordingLogger();
        $this->subject = new NodeTokenRevocation(
            new NodeIdentities($this->entries),
            new EventLogger(
                $this->logger,
                EventLogPolicy::default(),
            ),
        );
    }

    public function test_a_node_whose_registration_is_unchanged_is_not_revoked(): void
    {
        $this->storing(NodeFixture::entry());

        self::assertFalse($this->subject->isRevoked(NodeFixture::token(NodeFixture::entry())));
    }

    public function test_a_node_whose_entry_is_gone_is_revoked_and_logged(): void
    {
        $this->storing(null);

        self::assertTrue($this->subject->isRevoked(NodeFixture::token(NodeFixture::entry())));
        self::assertSame(
            [ServerEvent::NodeRevoked->value],
            $this->logger->events(),
        );
    }

    public function test_a_node_whose_password_changed_is_revoked(): void
    {
        $this->storing(NodeFixture::entry(
            'edge1',
            NodeRole::ReadOnly,
            NodeFixture::UUID,
            '{SSHA}another',
        ));

        self::assertTrue($this->subject->isRevoked(NodeFixture::token(NodeFixture::entry())));
    }

    public function test_any_other_identity_is_never_revoked_or_looked_up(): void
    {
        $this->entries
            ->expects(self::never())
            ->method('find');

        self::assertFalse($this->subject->isRevoked(BindToken::fromDn('cn=user,dc=foo,dc=bar')));
    }

    private function storing(?Entry $entry): void
    {
        $this->entries
            ->method('find')
            ->willReturn($entry);
    }
}
