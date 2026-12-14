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

namespace FreeDSx\Ldap\Server\Backend\Auth;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\NodeRefusedException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeIdentities;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Ldap\Server\Token\NodeToken;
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
        private EventLogger $events = new EventLogger(null),
    ) {}

    /**
     * @template T of AuthenticatedTokenInterface
     *
     * @param T $token
     * @return T|NodeToken
     *
     * @throws OperationException
     */
    public function elevate(AuthenticatedTokenInterface $token): AuthenticatedTokenInterface
    {
        // An identity acting for another was authorized, not authenticated, as the one it names.
        if ($token->getAuthorizingDn() !== null || !$this->isNode($token->getResolvedDn())) {
            return $token;
        }
        try {
            $node = $this->identities->find($this->spelling->dn($token->getResolvedDn()));
        } catch (NodeRefusedException $e) {
            $this->refuse(
                $token,
                $e,
            );
        }

        return NodeToken::of(
            $token,
            $node,
        );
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
        AuthenticatedTokenInterface $token,
        NodeRefusedException $refusal,
    ): never {
        $this->events->record(
            ServerEvent::NodeRefused,
            [
                EventContext::DN => $token->getResolvedDn()->toString(),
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
