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
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use Throwable;

/**
 * The node this server's own id names.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class OwnNode
{
    public function __construct(
        private ?NodeId $id,
        private AttributeTypeSpelling $spelling,
    ) {}

    /**
     * Where the node is registered, or null when the server has no id.
     */
    public function dn(): ?Dn
    {
        return $this->id === null
            ? null
            : NodeEntry::dnOf($this->id);
    }

    /**
     * Whether a bind by this name is a bind as the node.
     */
    public function isNamedBy(string $name): bool
    {
        $dn = $this->dn();

        if ($dn === null) {
            return false;
        }

        try {
            return $this->spelling
                ->dn(new Dn($name))
                ->equals($dn);
        } catch (Throwable) {
            return false;
        }
    }
}
