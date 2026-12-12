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

namespace Tests\Support\FreeDSx\Ldap\Server\Configuration;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeIdentity;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\NodeToken;
use RuntimeException;

/**
 * Builds node entries, stored or to register, and the sessions bound as them.
 */
final class NodeFixture
{
    public const UUID = 'f81d4fae-7dec-11d0-a765-00a0c91e6bf6';

    public const PASSWORD_HASH = '{ARGON2}$argon2id$v=19$m=7168,t=5,p=1$d3lBQTQ2TS9KV3lvNzRPUg'
        . '$DFq7FW/Cl1hkmIUILHM1Rens4u6n+iE2fxWzRQbwrKI';

    private function __construct() {}

    public static function entry(
        string $id = 'edge1',
        NodeRole $role = NodeRole::ReadOnly,
        string $uuid = self::UUID,
        string ...$passwords,
    ): Entry {
        $entry = NodeEntry::build(
            new NodeId($id),
            $role,
        )->set(
            'entryUUID',
            $uuid,
        );

        return $passwords === []
            ? $entry->set(
                'userPassword',
                self::PASSWORD_HASH,
            )
            : $entry->set(
                'userPassword',
                ...$passwords,
            );
    }

    /**
     * The entry a manager adds to register a node, its password given in the clear.
     */
    public static function registration(
        string $dn,
        string $password,
        string $role = NodeRole::ReadOnly->value,
    ): Entry {
        return Entry::fromArray(
            $dn,
            [
                'objectClass' => [NodeEntry::OBJECT_CLASS],
                NodeEntry::ATTRIBUTE_ROLE => [$role],
                'userPassword' => [$password],
            ],
        );
    }

    public static function token(Entry $entry): NodeToken
    {
        return NodeToken::of(
            BindToken::fromDn($entry->getDn()->toString()),
            NodeIdentity::fromEntry($entry) ?? throw new RuntimeException('The entry is not a node.'),
        );
    }
}
