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

use FreeDSx\Ldap\Exception\NodeRefusedException;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\NodeRefusedReason;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Token\NodeToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Server\Token\TokenRevocationInterface;

/**
 * Revokes a node's session once its entry is gone, replaced, or holds other passwords than when it bound.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NodeTokenRevocation implements TokenRevocationInterface
{
    public function __construct(
        private NodeIdentities $identities,
        private EventLogger $events,
    ) {}

    public function isRevoked(TokenInterface $token): bool
    {
        if (!$token instanceof NodeToken) {
            return false;
        }
        $reason = $this->refusalOf($token);

        if ($reason === null) {
            return false;
        }

        $this->events->record(
            ServerEvent::NodeRefused,
            [
                EventContext::DN => $token->getResolvedDn()->toString(),
                EventContext::REASON => $reason->value,
            ],
            $token,
        );

        return true;
    }

    /**
     * Why the node's session can no longer stand, or null while it can.
     */
    private function refusalOf(NodeToken $token): ?NodeRefusedReason
    {
        try {
            $current = $this->identities->find($token->getResolvedDn());
        } catch (NodeRefusedException $e) {
            return $e->reason;
        }

        return $current->isSameAs($token->getNode())
            ? null
            : NodeRefusedReason::Changed;
    }
}
