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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Provider\Access;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\AttributeProjection;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialWithholdingInterface;
use FreeDSx\Ldap\Sync\Provider\Access\SyncAudience;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

final class SyncAudienceTest extends TestCase
{
    private const UUID = '6f1c2b4e-0000-4000-8000-000000000001';

    public function test_a_node_is_decided_by_the_entry_uuid_its_selection_leaves_out(): void
    {
        $credentials = $this->createMock(CredentialWithholdingInterface::class);
        $credentials
            ->expects(self::once())
            ->method('withheldFrom')
            ->with(
                self::callback(static fn(Entry $sent): bool => $sent->get('entryUUID') === null),
                self::UUID,
            )
            ->willReturnArgument(0);
        $audience = SyncAudience::node(
            NodeFixture::token(NodeFixture::entry()),
            AttributeProjection::forRequest(
                [],
                false,
                SchemaResource::Core->load(),
            ),
            $credentials,
        );

        $audience->admit(Entry::create(
            'cn=alice,dc=example,dc=com',
            [
                'cn' => ['alice'],
                'entryUUID' => [self::UUID],
            ],
        ));
    }
}
