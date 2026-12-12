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

namespace FreeDSx\Ldap\Server\Token;

use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeIdentity;

/**
 * A server of the topology bound as its registered node.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class NodeToken extends BindToken
{
    private function __construct(
        AuthzId $authzId,
        ?string $authcId,
        int $version,
        private readonly NodeIdentity $node,
    ) {
        parent::__construct(
            $authzId,
            $authcId,
            $version,
        );
    }

    /**
     * The node as the identity the token authenticated, keeping any password change its policy requires.
     */
    public static function of(
        AuthenticatedTokenInterface $token,
        NodeIdentity $node,
    ): self {
        $nodeToken = new self(
            AuthzId::fromDn($token->getResolvedDn()),
            $token->getUsername(),
            $token->getVersion(),
            $node,
        );
        if ($token->mustChangePassword()) {
            $nodeToken->markMustChangePassword();
        }

        return $nodeToken;
    }

    public function getNode(): NodeIdentity
    {
        return $this->node;
    }
}
