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

namespace FreeDSx\Ldap\Sync\Provider\Source;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Sync\Provider\Result\SyncResult;
use FreeDSx\Ldap\Sync\Provider\Result\SyncResultProjector;
use Generator;

/**
 * Reads the content of a sync without a usable cookie: every live entry in scope the identity may see, as an add.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SyncRefresher
{
    public function __construct(
        private ReadBackendInterface $backend,
        private SyncResultProjector $projector,
        private SearchLimits $limits = new SearchLimits(),
    ) {}

    /**
     * @return Generator<SyncResult>
     */
    public function refresh(
        SearchRequest $request,
        ControlBag $controls,
        TokenInterface $token,
    ): Generator {
        // @todo A replica needs every value in one message; offer ranged values to consumers that can complete them.
        $result = $this->backend->search(
            $this->withSyncUuid($request),
            SubentryVisibility::All,
            $controls,
            // The privileged control lets a replica read its whole scope past the server's lookthrough and time limits.
            (new SearchLimits(
                maxSearchTimeLimit: 0,
                maxSearchLookthrough: 0,
                maxLinkedValues: 0,
            ))->mergedOver($this->limits),
            // RFC 4533 §4.2: the attributes computed per read are left out of every entry sent.
            withDerived: false,
        );

        foreach ($result->entries() as $entry) {
            $synced = $this->projector->projectSearched(
                $entry,
                $request,
                $token,
            );

            if ($synced !== null) {
                yield $synced;
            }
        }
    }

    /**
     * The request with entryUUID added to a selection, since RFC 4533 sends it in the syncStateValue control.
     */
    private function withSyncUuid(SearchRequest $request): SearchRequest
    {
        if ($request->getAttributes() === []) {
            return $request;
        }

        $widened = clone $request;

        return $widened->setAttributes(
            ...$request->getAttributes(),
            ...[new Attribute(AttributeTypeOid::NAME_ENTRY_UUID)],
        );
    }
}
