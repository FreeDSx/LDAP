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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Node;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextBuilder;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;

/**
 * The entry of one server of the topology, named by its node id.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NodeEntry
{
    public const OBJECT_CLASS = 'freeDSxNode';

    public const ATTRIBUTE_ROLE = 'freeDSxNodeRole';

    /**
     * Held while the node may change its own password, which it may do once.
     */
    public const ATTRIBUTE_ROTATION_REQUESTED = 'freeDSxNodeRotationRequested';

    /**
     * The SASL mechanism the node last bound with, absent after a simple bind.
     */
    public const ATTRIBUTE_BIND_MECHANISM = 'freeDSxNodeBindMechanism';

    public const ATTRIBUTE_ALLOW_GROUP = 'freeDSxCredentialAllowGroup';

    public const ATTRIBUTE_ALLOW_SUBTREE = 'freeDSxCredentialAllowSubtree';

    public const ATTRIBUTE_DENY_GROUP = 'freeDSxCredentialDenyGroup';

    public const ATTRIBUTE_DENY_SUBTREE = 'freeDSxCredentialDenySubtree';

    /**
     * The attributes saying whose credentials a read-only node may hold.
     */
    public const CREDENTIAL_POLICY = [
        self::ATTRIBUTE_ALLOW_GROUP,
        self::ATTRIBUTE_ALLOW_SUBTREE,
        self::ATTRIBUTE_DENY_GROUP,
        self::ATTRIBUTE_DENY_SUBTREE,
    ];

    public static function dnOf(NodeId $id): Dn
    {
        return new Dn('cn=' . $id->toString() . ',' . ConfigDn::Nodes->value);
    }

    public static function build(
        NodeId $id,
        NodeRole $role,
    ): Entry {
        return Entry::fromArray(
            self::dnOf($id)->toString(),
            [
                'objectClass' => [
                    ObjectClassOid::NAME_TOP,
                    ConfigContextBuilder::OBJECT_CLASS,
                    self::OBJECT_CLASS,
                ],
                'cn' => [$id->toString()],
                self::ATTRIBUTE_ROLE => [$role->value],
            ],
        );
    }

    /**
     * Whether the DN is where a node is registered, directly beneath the container.
     */
    public static function isNode(Dn $dn): bool
    {
        return $dn->isChildOf(ConfigDn::Nodes->dn());
    }
}
