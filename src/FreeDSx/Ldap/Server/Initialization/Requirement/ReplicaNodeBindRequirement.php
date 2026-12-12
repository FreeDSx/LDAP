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

namespace FreeDSx\Ldap\Server\Initialization\Requirement;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Operation\Request\SimpleBindRequest;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;
use Throwable;

/**
 * A replica that binds to its primary as a registered node binds as the node its own id names.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ReplicaNodeBindRequirement implements RequirementInterface
{
    public function __construct(
        private ReplicationConfig $config,
        private AttributeTypeSpelling $spelling,
    ) {}

    public function assertMet(): void
    {
        $bind = $this->config->getConsumer()?->getBind();

        if ($bind instanceof SimpleBindRequest && $this->namesAnotherNode($bind->getUsername())) {
            throw new RuntimeException(
                'The replica binds to its primary as a node other than its own. Bind as the node named by its id.',
            );
        }
    }

    private function namesAnotherNode(string $name): bool
    {
        $id = $this->config->getId();

        try {
            $dn = $this->spelling->dn(new Dn($name));
        } catch (Throwable) {
            return false;
        }

        return NodeEntry::isNode($dn) && ($id === null || !$dn->equals(NodeEntry::dnOf($id)));
    }
}
