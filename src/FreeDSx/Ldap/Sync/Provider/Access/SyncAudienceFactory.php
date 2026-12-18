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

use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission\SearchResultGateFactory;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\AttributeProjection;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Token\TokenInterface;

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
    ) {}

    public function forRequest(
        SearchRequest $request,
        TokenInterface $token,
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
        );
    }
}
