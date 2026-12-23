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

namespace FreeDSx\Ldap\Sync\Consumer\Credential\Rotation;

use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\OwnNode;

/**
 * Whether the manager asked this replica to change its password, by the replica's own copy of its node entry.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class RotationRequest
{
    public function __construct(
        private ReadEntryInterface $entries,
        private OwnNode $ownNode,
    ) {}

    public function isOpen(): bool
    {
        $dn = $this->ownNode->dn();

        return $dn !== null
            && $this->entries->find($dn->normalize())
                ?->has(NodeEntry::ATTRIBUTE_ROTATION_REQUESTED) === true;
    }
}
