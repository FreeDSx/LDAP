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

namespace FreeDSx\Ldap\Sync\Provider\Result;

use FreeDSx\Ldap\Control\Sync\SyncStateControl;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AccessDeniedException;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Search\Filter\FilterAttributes;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Derived\DerivedAttributeTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\LinkedLeafWitness;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Server\Utility\Uuid;
use FreeDSx\Ldap\Sync\Provider\Access\NodeWithholding;
use FreeDSx\Ldap\Sync\Provider\Access\SyncAudience;
use WeakMap;

/**
 * Turns a live entry or a journal change into an RFC 4533 sync result, as far as its audience may see it.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class SyncResultProjector
{
    use DerivedAttributeTrait;

    /**
     * Memo of whether the request selects any derived attribute.
     *
     * @var WeakMap<object, bool>
     */
    private WeakMap $derivedSelections;

    public function __construct(
        private AccessControlInterface $accessControl,
        private FilterEvaluatorInterface $filterEvaluator,
        private LinkedLeafWitness $linkedLeaves,
        private EventLogger $eventLogger = new EventLogger(null),
        private LinkedAttributes $linked = new LinkedAttributes(new Schema()),
        private NodeWithholding $nodeWithholding = new NodeWithholding(),
    ) {
        $this->derivedSelections = new WeakMap();
    }

    /**
     * What a changed entry is read with: every linked value, and the back-links the request selects.
     */
    public function fetchProjectionFor(SearchRequest $request): EntryProjection
    {
        // @todo A replica needs every value in one message; offer ranged values to consumers that can complete them.
        return new EntryProjection(
            linkCap: null,
            backlinks: $this->linked
                ->backlinks()
                ->selectedBy($request->getAttributes()),
        );
    }

    /**
     * A search result (already filter-matched by the backend) as an add, if the audience is sent it.
     */
    public function projectSearched(
        Entry $entry,
        SearchRequest $request,
        SyncAudience $audience,
    ): ?SyncResult {
        $visible = $this->isVisible(
            $entry,
            $audience,
        );

        if (!$visible) {
            return null;
        }
        $content = $this->content(
            $entry,
            $request,
            $audience,
        );

        if ($content === null) {
            return null;
        }

        return $this->addResult(
            $entry,
            $content,
        );
    }

    /**
     * Whether the sync identity could see an entry at the DN, which every access rule judges by the DN alone.
     */
    public function isVisibleAt(
        TokenInterface $token,
        Dn $dn,
    ): bool {
        return $this->accessControl->isEntryVisible(
            $token,
            new Entry($dn),
        );
    }

    /**
     * The name of the rule hiding an entry at the DN from the sync identity, or null when there is none.
     */
    public function ruleHidingAt(
        TokenInterface $token,
        Dn $dn,
    ): ?string {
        try {
            $this->accessControl->authorizeOperation(
                OperationType::Search,
                $token,
                $dn,
            );
        } catch (OperationException $e) {
            return AccessDeniedException::ruleBehind($e);
        }

        return null;
    }

    /**
     * A freshly fetched changed entry, or a delete once a change scopes it out (RFC 4533 §3.3.1).
     *
     * @param ?Dn $lastVisible The last in-scope DN the sync identity could see the entry at in the window.
     */
    public function projectFetched(
        Entry $entry,
        string $entryUuid,
        bool $isAdded,
        ?Dn $lastVisible,
        SearchRequest $request,
        SyncAudience $audience,
    ): ?SyncResult {
        $visible = $this->isVisible(
            $entry,
            $audience,
        );

        if (!$visible) {
            return $this->projectLeft(
                $entryUuid,
                $lastVisible,
            );
        }

        $filter = $request->getFilter();
        // A fetched entry carries only the selected back-links, and the witness adds the ones the filter names.
        $judged = $this->linkedLeaves->witness(
            $entry,
            $filter,
        );
        $matched = $this->filterEvaluator->evaluate(
            $judged,
            $filter,
        );
        // A match on what the identity may not read leaves its view as a filter miss does.
        $content = $matched
            ? $this->content(
                $entry,
                $request,
                $audience,
            )
            : null;

        // Visible where it is now, so naming it there leaks nothing.
        if ($content === null) {
            return $this->deleteResult(
                $lastVisible ?? $entry->getDn(),
                $entryUuid,
            );
        }

        return $this->addResult(
            $entry,
            $content,
            $isAdded
                ? SyncStateControl::STATE_ADD
                : SyncStateControl::STATE_MODIFY,
        );
    }

    /**
     * A delete named by the last DN the identity could see the entry at, unless its pre-image shows it was never held.
     *
     * @param ?Dn $lastVisible The last in-scope DN the sync identity could see the entry at in the window.
     */
    public function projectDeleted(
        PendingChange $change,
        ?Dn $lastVisible,
        bool $changedEarlier,
        SearchRequest $request,
        SyncAudience $audience,
    ): ?SyncResult {
        if ($lastVisible === null) {
            return null;
        }

        // After an earlier change in the window, the pre-image no longer shows what the consumer holds.
        $held = $changedEarlier || $this->preImageMatched(
            $change,
            $request,
            $audience,
        );

        if (!$held) {
            return null;
        }

        return $this->deleteResult(
            $lastVisible,
            $change->entryUuid,
        );
    }

    /**
     * An entry gone from the consumer's view, named by the last DN the identity could see it at (RFC 4533 §7).
     *
     * @param ?Dn $lastVisible The last in-scope DN the sync identity could see the entry at in the window.
     */
    public function projectLeft(
        string $entryUuid,
        ?Dn $lastVisible,
    ): ?SyncResult {
        if ($lastVisible === null) {
            return null;
        }

        return $this->deleteResult(
            $lastVisible,
            $entryUuid,
        );
    }

    /**
     * Visibility is settled ahead of the audience, as only it keeps the server's own contexts from every identity.
     */
    private function isVisible(
        Entry $entry,
        SyncAudience $audience,
    ): bool {
        return $this->accessControl->isEntryVisible(
            $audience->token,
            $entry,
        );
    }

    private function deleteResult(
        Dn $dn,
        string $entryUuid,
    ): ?SyncResult {
        $binaryUuid = $this->binaryUuidOrSkip(
            $entryUuid,
            $dn,
        );

        if ($binaryUuid === null) {
            return null;
        }

        return new SyncResult(
            new SearchResultEntry(new Entry($dn)),
            new SyncStateControl(
                SyncStateControl::STATE_DELETE,
                $binaryUuid,
            ),
        );
    }

    /**
     * The content sent for the entry, keyed by the entry's own UUID since a selection may leave it out of the content.
     */
    private function addResult(
        Entry $entry,
        Entry $content,
        int $state = SyncStateControl::STATE_ADD,
    ): ?SyncResult {
        $uuid = $entry->getUuid();

        if ($uuid === null) {
            return null;
        }

        $binaryUuid = $this->binaryUuidOrSkip(
            $uuid,
            $entry->getDn(),
        );

        if ($binaryUuid === null) {
            return null;
        }

        return new SyncResult(
            new SearchResultEntry($content),
            new SyncStateControl(
                $state,
                $binaryUuid,
            ),
        );
    }

    /**
     * The entry as sent, without the attributes computed per read (RFC 4533 §4.2), or null when the audience is not.
     */
    private function content(
        Entry $entry,
        SearchRequest $request,
        SyncAudience $audience,
    ): ?Entry {
        $admitted = $audience->admit($entry);

        if ($admitted === null) {
            return null;
        }
        $content = $this->nodeWithholding->withheldFrom(
            $admitted,
            $audience->token,
        );

        if (!$this->selectsDerived($request)) {
            return $content;
        }

        // A replica serving as a provider may still hold values a provider sent before replicas dropped them.
        return self::withoutDerivedAttributes($content);
    }

    private function selectsDerived(SearchRequest $request): bool
    {
        return $this->derivedSelections[$request] ??= self::derivedTypesRequested($request->getAttributes()) !== [];
    }

    private function preImageMatched(
        PendingChange $change,
        SearchRequest $request,
        SyncAudience $audience,
    ): bool {
        if ($change->preImage === null) {
            return false;
        }

        // A consumer ignores a delete for an entry it never held, where withholding one leaves it stale forever.
        if ($this->namesSomethingHeldApart($request->getFilter())) {
            return true;
        }

        $matched = $this->filterEvaluator->evaluate(
            $change->preImage,
            $request->getFilter(),
        );

        // An identity sent what its search returns held the entry only if it matched on what it may read.
        return $matched && $audience->admits($change->preImage);
    }

    /**
     * Whether the filter rests on values kept outside the entry.
     */
    private function namesSomethingHeldApart(FilterInterface $filter): bool
    {
        $referenced = FilterAttributes::referenced($filter);

        if ($referenced === null) {
            return true;
        }

        foreach ($referenced as $attribute) {
            if ($this->linked->heldApartUnder($attribute) !== []) {
                return true;
            }
        }

        return false;
    }

    /**
     * The 16-byte UUID for a sync state control, or null (skipping the entry) when the stored entryUUID is
     * malformed, so one corrupt value cannot abort the whole stream.
     */
    private function binaryUuidOrSkip(
        string $uuid,
        Dn $dn,
    ): ?string {
        try {
            return Uuid::toBinary($uuid);
        } catch (InvalidArgumentException) {
            $this->eventLogger->record(
                ServerEvent::SyncEntrySkipped,
                [
                    EventContext::DN => $dn->toString(),
                    EventContext::REASON => 'invalid entryUUID',
                ],
            );

            return null;
        }
    }
}
