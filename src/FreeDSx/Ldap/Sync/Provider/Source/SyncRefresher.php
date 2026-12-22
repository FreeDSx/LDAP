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
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\JournalLapsedException;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchReadOptions;
use FreeDSx\Ldap\Server\ReadDeadline;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use FreeDSx\Ldap\Sync\Provider\Result\SyncResult;
use FreeDSx\Ldap\Sync\Provider\Result\SyncResultBatcher;
use FreeDSx\Ldap\Sync\Provider\Result\SyncResultProjector;
use Generator;

/**
 * Reads the refresh phase of a sync: every live entry in scope, or with a usable cookie the changes since it.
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
        private SyncChanges $changes,
        private SearchLimits $limits = new SearchLimits(),
        private SyncResultBatcher $batcher = new SyncResultBatcher(),
    ) {}

    /**
     * The changes since a cookie's seq, batched as they are sent.
     *
     * @param int $throughSeq The seq the refresh's cookie claims, which is also where a persist phase resumes.
     * @return Generator<LdapMessageResponse>
     *
     * @throws JournalLapsedException
     * @throws OperationException
     */
    public function refreshSince(
        int $sinceSeq,
        int $throughSeq,
        SyncQuery $query,
        ReadDeadline $deadline,
    ): Generator {
        yield from $this->batcher->batch(
            $this->changes->since(
                $sinceSeq,
                $throughSeq,
                $query,
                $deadline,
            ),
            $query->messageId,
        );
    }

    /**
     * Every live entry in scope the identity may see, as an add.
     *
     * @return Generator<SyncResult>
     */
    public function refresh(
        SyncQuery $query,
        ControlBag $controls,
    ): Generator {
        $request = $query->request;

        // @todo A replica needs every value in one message; offer ranged values to consumers that can complete them.
        $result = $this->backend->search(
            $this->withSyncUuid($request),
            SubentryVisibility::All,
            $controls,
            // The privileged control lets its holder read the whole scope past the server's search limits.
            new SearchReadOptions(
                limits: (new SearchLimits(
                    maxSearchSize: 0,
                    maxSearchTimeLimit: 0,
                    maxSearchLookthrough: 0,
                    maxLinkedValues: 0,
                ))->mergedOver($this->limits),
                // RFC 4533 §4.2: the attributes computed per read are left out of every entry sent.
                attributes: SearchAttributes::Stored,
                signal: $query->cancellation,
            ),
        );

        foreach ($result->entries() as $entry) {
            $synced = $this->projector->projectSearched(
                $entry,
                $request,
                $query->audience,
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
