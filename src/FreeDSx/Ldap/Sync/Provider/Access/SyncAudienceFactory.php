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

namespace FreeDSx\Ldap\Sync\Provider\Access;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission\SearchResultGateFactory;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\AttributeProjection;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialAttributes;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyEvaluator;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NodeCredentialPolicies;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Token\NodeToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups\GroupWatch;

/**
 * Builds the audience of one sync request for the identity it runs as.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SyncAudienceFactory
{
    public function __construct(
        private SearchResultGateFactory $gates,
        private Schema $schema,
        private CredentialPolicyEvaluator $evaluator,
        private NodeCredentialPolicies $policies,
        private NamingContextRegistry $namingContexts,
        private GroupWatch $groups,
    ) {}

    /**
     * @param bool $persists Whether the sync persists after its refresh.
     *
     * @throws OperationException when the credentials a node may be sent cannot be decided
     */
    public function forRequest(
        SearchRequest $request,
        TokenInterface $token,
        bool $persists,
    ): SyncAudience {
        if (SyncAudience::isAclRestricted($token)) {
            return SyncAudience::searcher(
                $token,
                $this->gates->forRequest(
                    $request,
                    $token,
                ),
            );
        }

        return SyncAudience::node(
            $token,
            AttributeProjection::forRequest(
                $request->getAttributes(),
                $request->getAttributesOnly(),
                $this->schema,
            ),
            $this->credentialsFor(
                $request,
                $token,
                $persists,
            ),
        );
    }

    /**
     * @throws OperationException
     */
    private function credentialsFor(
        SearchRequest $request,
        TokenInterface $token,
        bool $persists,
    ): CredentialWithholdingInterface {
        if (!$token instanceof NodeToken) {
            return new NoCredentialWithholding();
        }

        $node = $token->getNode();
        $base = $request->getBaseDn() ?? new Dn('');

        // The configuration a node syncs holds no account, and editing a policy there must not restart that sync.
        $isPolicyDecided = CredentialAttributes::areRestrictedFor($token)
            && !$this->namingContexts->isWithinServerInternal($base);

        if (!$isPolicyDecided) {
            return new NoCredentialWithholding($node->role->value);
        }

        return new PolicyCredentialWithholding(
            $this->evaluator,
            $this->policies,
            $this->schema,
            $node->id,
            $base,
            $this->groups,
            $persists,
        );
    }
}
