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

namespace Tests\Support\FreeDSx\Ldap\Sync\Scripted;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use Tests\Support\FreeDSx\Ldap\Server\Command\SyncOptionGroup;

/**
 * A shared configuration a replica can adopt, its sections holding no setting but the forward interval, and its node.
 */
final class ScriptedSharedSections
{
    public const LIMITS_UUID = '00000000-0000-4000-8000-0000000000b1';

    private const NODE_UUID = '00000000-0000-4000-8000-0000000000b5';

    /**
     * Matches the replica harness, whose forwards are polled every 50 milliseconds.
     */
    private const FORWARD_INTERVAL_MS = '50';

    private const UUIDS = [
        ConfigDn::Limits->value => self::LIMITS_UUID,
        ConfigDn::Auth->value => '00000000-0000-4000-8000-0000000000b2',
        ConfigDn::Password->value => '00000000-0000-4000-8000-0000000000b3',
        ConfigDn::Replication->value => '00000000-0000-4000-8000-0000000000b4',
        ConfigDn::Access->value => '00000000-0000-4000-8000-0000000000b6',
    ];

    private function __construct() {}

    /**
     * @return list<LdapMessageResponse>
     */
    public static function adds(ScriptedSyncMessages $messages): array
    {
        $adds = [];

        foreach (self::UUIDS as $dn => $uuid) {
            $adds[] = $messages->add(
                $dn,
                self::attributes($dn),
                $uuid,
            );
        }

        // The replica's own node entry, carrying no credential policy, which otherwise refuses every account.
        $adds[] = $messages->add(
            SyncOptionGroup::REPLICA_DN,
            [
                'objectClass' => [
                    'top',
                    'freeDSxServerConfig',
                    'freeDSxNode',
                ],
                'cn' => [SyncOptionGroup::REPLICA_ID],
                NodeEntry::ATTRIBUTE_ROLE => [NodeRole::ReadOnly->value],
            ],
            self::NODE_UUID,
        );

        return $adds;
    }

    /**
     * @return array<string, list<string>>
     */
    public static function attributes(string $dn): array
    {
        $attributes = [
            'objectClass' => [
                'top',
                'freeDSxServerConfig',
            ],
            'cn' => [(new Dn($dn))->getRdn()->getValue()],
        ];

        if ($dn === ConfigDn::Replication->value) {
            $attributes['freeDSxReplicationForwardInterval'] = [self::FORWARD_INTERVAL_MS];
        }

        return $attributes;
    }
}
