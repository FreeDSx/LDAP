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
use FreeDSx\Ldap\Operation\Request\BindRequest;
use FreeDSx\Ldap\Operation\Request\SaslBindRequest;
use FreeDSx\Ldap\Operation\Request\SimpleBindRequest;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;
use FreeDSx\Sasl\Mechanism\MechanismName;
use Throwable;

use function strtoupper;

/**
 * A replica binds to its primary as the node its own id names, which a SASL bind leaves for the primary to decide.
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
        $consumer = $this->config->getConsumer();

        if ($consumer === null) {
            return;
        }
        $bind = $consumer->getBind();

        if ($this->isAuthenticatedSasl($bind) || $this->isOwnNodeBind($bind)) {
            return;
        }

        throw new RuntimeException(
            'The replica does not bind to its primary as its own node. Bind as the node named by its id, with a simple '
            . 'bind and its password or a SASL bind such as EXTERNAL.',
        );
    }

    /**
     * The primary decides which node a SASL bind is, as long as it identifies someone.
     */
    private function isAuthenticatedSasl(?BindRequest $bind): bool
    {
        return $bind instanceof SaslBindRequest
            && strtoupper($bind->getMechanism()) !== MechanismName::ANONYMOUS->value;
    }

    /**
     * A simple bind without a password is unauthenticated, which a primary refuses.
     */
    private function isOwnNodeBind(?BindRequest $bind): bool
    {
        return $bind instanceof SimpleBindRequest
            && $bind->getPassword() !== ''
            && $this->namesOwnNode($bind->getUsername());
    }

    private function namesOwnNode(string $name): bool
    {
        $id = $this->config->getId();

        if ($id === null) {
            return false;
        }

        try {
            return $this->spelling->dn(new Dn($name))->equals(NodeEntry::dnOf($id));
        } catch (Throwable) {
            return false;
        }
    }
}
