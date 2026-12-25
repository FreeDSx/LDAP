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

namespace FreeDSx\Ldap\Server\Backend\Auth\Elevation;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\NodeRefusedException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeBindMechanismRecorder;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeIdentities;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Ldap\Server\Token\NodeToken;
use FreeDSx\Sasl\Mechanism\MechanismName;
use Throwable;

use function strlen;

/**
 * Makes an identity that authenticated as a registered node's entry that node.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NodeElevation
{
    public function __construct(
        private NodeIdentities $identities,
        private AttributeTypeSpelling $spelling,
        private NodeAdmission $admission,
        private NodeBindMechanismRecorder $mechanisms,
        private EventLogger $events = new EventLogger(null),
    ) {}

    /**
     * @template T of AuthenticatedTokenInterface
     *
     * @param T $token
     * @param ?MechanismName $mechanism The SASL mechanism it authenticated with, null for a simple bind.
     * @return T|NodeToken
     *
     * @throws OperationException
     */
    public function elevate(
        AuthenticatedTokenInterface $token,
        ?MechanismName $mechanism,
    ): AuthenticatedTokenInterface {
        // An identity acting for another was authorized, not authenticated, as the one it names.
        if ($token->getAuthorizingDn() !== null || !$this->isNode($token->getResolvedDn())) {
            return $token;
        }
        $dn = $this->spelling->dn($token->getResolvedDn());

        try {
            $this->admission->assertAdmits();
            $node = $this->identities->find($dn);
        } catch (NodeRefusedException $e) {
            $this->refuse(
                $token->getResolvedDn()->toString(),
                $e,
                $token,
            );
        }
        $this->mechanisms->record(
            $dn,
            $node,
            $mechanism,
        );

        return NodeToken::of(
            $token,
            $node,
        );
    }

    /**
     * Refuses a node's bind name before its password is checked when this server or connection admits no node.
     *
     * @throws OperationException
     */
    public function assertAdmitsName(string $name): void
    {
        if (!$this->isNodeName($name)) {
            return;
        }

        try {
            $this->admission->assertAdmits();
        } catch (NodeRefusedException $e) {
            $this->refuse(
                $name,
                $e,
            );
        }
    }

    /**
     * Whether a DN names a node, in whatever spelling of its attribute types.
     */
    public function isNode(Dn $dn): bool
    {
        return NodeEntry::isNode($this->spelling->dn($dn));
    }

    /**
     * Whether a bind name is a node's DN, as a name that is no DN at all never is.
     */
    public function isNodeName(string $name): bool
    {
        if (strlen($name) > Dn::MAX_LENGTH) {
            return false;
        }

        try {
            return $this->isNode(new Dn($name));
        } catch (Throwable) {
            return false;
        }
    }

    /**
     * Answers as a wrong password would, logging why the node was refused.
     *
     * @throws OperationException
     */
    private function refuse(
        string $dn,
        NodeRefusedException $refusal,
        ?AuthenticatedTokenInterface $token = null,
    ): never {
        $this->events->record(
            ServerEvent::NodeRefused,
            [
                EventContext::DN => $dn,
                EventContext::REASON => $refusal->reason->value,
            ],
            $token,
        );

        throw new OperationException(
            PasswordAuthenticatableInterface::INVALID_CREDENTIALS,
            ResultCode::INVALID_CREDENTIALS,
            $refusal,
        );
    }
}
