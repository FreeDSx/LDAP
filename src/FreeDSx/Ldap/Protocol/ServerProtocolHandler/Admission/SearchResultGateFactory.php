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

namespace FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission;

use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\AttributeProjection;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\StrippedEntryMatcher;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Builds the gate a search's results pass through for the identity running it.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SearchResultGateFactory
{
    public function __construct(
        private AccessControlInterface $accessControl,
        private StrippedEntryMatcher $strippedMatcher,
        private Schema $schema,
        private bool $fixedAccess = false,
    ) {}

    public function forRequest(
        SearchRequest $request,
        TokenInterface $token,
    ): SearchResultGate {
        return new SearchResultGate(
            $this->accessControl,
            $this->strippedMatcher,
            AttributeProjection::forRequest(
                $request->getAttributes(),
                $request->getAttributesOnly(),
                $this->schema,
            ),
            $token,
            $request->getFilter(),
            $this->fixedAccess,
        );
    }
}
