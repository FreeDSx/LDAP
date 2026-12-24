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
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\NodeAdmission;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\CredentialHashFloor;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Config\ConnectionProtection;
use FreeDSx\Ldap\Server\Config\PasswordHashLimits;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Config\Replication\ReplicationConfidentiality;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeIdentities;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeIdentity;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\OwnNode;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\FailureLockout;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Clock\SystemClock;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\NodeToken;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Protocol\Queue\FixedConnectionControl;

/**
 * Builds node entries, stored or to register, and the sessions bound as them.
 */
final class NodeFixture
{
    public const UUID = 'f81d4fae-7dec-11d0-a765-00a0c91e6bf6';

    public const PASSWORD_HASH = '{ARGON2}$argon2id$v=19$m=7168,t=5,p=1$d3lBQTQ2TS9KV3lvNzRPUg'
        . '$DFq7FW/Cl1hkmIUILHM1Rens4u6n+iE2fxWzRQbwrKI';

    public const OTHER_PASSWORD_HASH = '{ARGON2}$argon2id$v=19$m=7168,t=5,p=1$UzZ4ejFTdGtYY0xCb2RNOQ'
        . '$4z/Vvxzp8mOEGgepeFkO00TUiXbKVXB5Kv27a75nE/o';

    /**
     * A password hashed with bcrypt at cost 4, below the default minimum cost of 10.
     */
    public const BELOW_FLOOR_PASSWORD_HASH = '{BCRYPT}$2y$04$EGUIFPm0twiqGKv1A362eOsfVtFHwdMchOkEuubbe86JZ5wsTzFRa';

    private function __construct() {}

    public static function identities(
        ReadEntryInterface $entries,
        ClockInterface $clock = new SystemClock(),
    ): NodeIdentities {
        return new NodeIdentities(
            $entries,
            new CredentialHashFloor(new PasswordHashLimits()),
            new AccountStateEvaluator(
                $clock,
                new FailureLockout($clock),
            ),
        );
    }

    /**
     * The node a replica registered as edge1 runs as.
     */
    public static function ownNode(): OwnNode
    {
        return new OwnNode(
            new NodeId('edge1'),
            new AttributeTypeSpelling(SchemaResource::Core->load()),
        );
    }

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
     * A node the manager asked to change its own password.
     */
    public static function askedToRotate(string $password = self::PASSWORD_HASH): Entry
    {
        return self::entry()
            ->set(
                'userPassword',
                $password,
            )
            ->set(
                NodeEntry::ATTRIBUTE_ROTATION_REQUESTED,
                '20261222120000Z',
            );
    }

    /**
     * The entry a manager adds to register a node, its password given in the clear, already hashed, or left out.
     */
    public static function registration(
        string $dn,
        ?string $password,
        string $role = NodeRole::ReadOnly->value,
    ): Entry {
        $entry = Entry::fromArray(
            $dn,
            [
                'objectClass' => [NodeEntry::OBJECT_CLASS],
                NodeEntry::ATTRIBUTE_ROLE => [$role],
            ],
        );

        return $password === null
            ? $entry
            : $entry->set(
                'userPassword',
                $password,
            );
    }

    /**
     * What a provider requiring replication confidentiality admits, over a connection protected or not.
     */
    public static function admission(
        bool $isReplica = false,
        bool $isProtected = true,
    ): NodeAdmission {
        return new NodeAdmission(
            self::confidentiality($isProtected),
            $isReplica,
        );
    }

    /**
     * A provider's replication confidentiality requirement over a connection protected or not.
     */
    public static function confidentiality(bool $isProtected = true): ReplicationConfidentiality
    {
        return new ReplicationConfidentiality(
            new ConnectionProtection(
                new FixedConnectionControl($isProtected),
                false,
            ),
            true,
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
