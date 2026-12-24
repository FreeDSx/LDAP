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

namespace FreeDSx\Ldap\Server\Vlv;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Control\Sorting\SortingControl;
use FreeDSx\Ldap\Entry\Entries;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponse;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponses;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission\SearchResultGate;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Search\ServerSearchTrait;
use FreeDSx\Ldap\Server\AccessControl\Read\ReadVerdict;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageSlice;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchReadOptions;
use FreeDSx\Ldap\Server\ReadDeadline;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;

use function count;
use function min;

/**
 * Reads a VLV window straight from storage when nothing the identity may not see could change the list.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class VlvStorageReader
{
    use ServerSearchTrait;

    public function __construct(
        private ReadBackendInterface $backend,
        private HeldResponses $heldResponses,
        private SearchLimits $limits = new SearchLimits(),
    ) {}

    /**
     * The window storage counts and reads, or null when only walking the list can place the target or admit it.
     *
     * @throws OperationException
     */
    public function read(
        SearchRequest $request,
        ControlBag $controls,
        VlvRequest $vlv,
        SearchResultGate $gate,
        ReadDeadline $deadline,
        LdapMessageRequest $answering,
    ): ?VlvWindow {
        $placement = $this->placementOf(
            $controls,
            $vlv->target,
            $gate,
        );
        if ($placement === TargetPlacement::ByWalking) {
            return null;
        }
        $subentries = $this->subentryVisibility(
            $controls,
            $request,
        );
        $listSize = $this->backend->countMatches(
            $request,
            $subentries,
            $controls,
            new SearchReadOptions(limits: $this->limits),
        );
        if ($listSize === null) {
            return null;
        }
        $target = $this->targetIn(
            $request,
            $controls,
            $subentries,
            $vlv->target,
            $placement,
            $listSize,
        );
        if ($target === null) {
            return null;
        }

        return $this->windowAt(
            new PlacedTarget(
                $target,
                $listSize,
                $placement,
                $subentries,
            ),
            $request,
            $controls,
            $vlv,
            $gate,
            $deadline,
            $answering,
        );
    }

    /**
     * The window read around a placed target, provided the placement still holds once it is read.
     *
     * @throws OperationException
     */
    private function windowAt(
        PlacedTarget $placed,
        SearchRequest $request,
        ControlBag $controls,
        VlvRequest $vlv,
        SearchResultGate $gate,
        ReadDeadline $deadline,
        LdapMessageRequest $answering,
    ): ?VlvWindow {
        $span = $vlv->spanAround(
            $placed->position,
            $placed->listSize,
            $this->effectiveLimit(
                $request->getSizeLimit(),
                $this->limits->maxSearchSize(),
            ),
        );
        $held = $this->heldResponses->start($answering);
        $entries = $this->entriesIn(
            $request,
            $controls,
            $placed->subentries,
            $span,
            $gate,
            $held,
            $deadline,
        );

        // Only the walk accounts for a reload that changed what the identity sees, or may read of the key, meanwhile.
        if ($entries === null || $this->placementOf($controls, $vlv->target, $gate) !== $placed->placement) {
            return null;
        }

        return new VlvWindow(
            new Entries(...$entries),
            $placed->position,
            $placed->listSize,
            $span->isSizeLimited,
            $held,
        );
    }

    /**
     * Only a sorted list the identity sees in full is placed without walking, nor a key read differently by entry.
     */
    private function placementOf(
        ControlBag $controls,
        OffsetTarget|ValueTarget $target,
        SearchResultGate $gate,
    ): TargetPlacement {
        $sort = $controls->get(Control::OID_SORTING);
        $isSorted = $sort instanceof SortingControl && $sort->getSortKeys() !== [];
        if (!$isSorted || !$gate->admitsEveryMatch()) {
            return TargetPlacement::ByWalking;
        }
        if ($target instanceof OffsetTarget) {
            return TargetPlacement::ByOffset;
        }
        if ($target->isConcealed) {
            return TargetPlacement::AtEdge;
        }

        // The key's verdict is current only because the check above has just followed any reload.
        return match ($gate->readVerdict($target->primaryKey->getAttribute())) {
            ReadVerdict::Deny => TargetPlacement::AtEdge,
            ReadVerdict::Allow => TargetPlacement::AfterAhead,
            ReadVerdict::PerEntry => TargetPlacement::ByWalking,
        };
    }

    /**
     * A key absent everywhere is reached first, or past the end in reverse order; a readable one is counted up to.
     *
     * @throws OperationException
     */
    private function targetIn(
        SearchRequest $request,
        ControlBag $controls,
        SubentryVisibility $subentries,
        OffsetTarget|ValueTarget $target,
        TargetPlacement $placement,
        int $listSize,
    ): ?int {
        if ($target instanceof OffsetTarget) {
            return $target->positionIn($listSize);
        }
        if ($placement === TargetPlacement::AtEdge) {
            return $target->primaryKey->getUseReverseOrder()
                ? $listSize + 1
                : 1;
        }

        return $this->positionAfterAhead(
            $request,
            $controls,
            $subentries,
            $target,
            $listSize,
        );
    }

    /**
     * The typedown target follows the entries storage orders ahead of its assertion.
     *
     * @throws OperationException
     */
    private function positionAfterAhead(
        SearchRequest $request,
        ControlBag $controls,
        SubentryVisibility $subentries,
        ValueTarget $target,
        int $listSize,
    ): ?int {
        $ahead = $this->backend->countAhead(
            $request,
            $subentries,
            $controls,
            $target->assertion,
            new SearchReadOptions(limits: $this->limits),
        );

        // The two counts share no snapshot, and a write between them could count more ahead than the list holds.
        return $ahead === null
            ? null
            : min(
                $ahead + 1,
                $listSize + 1,
            );
    }

    /**
     * Only the window's positions are read, by their offset in the sorted list.
     *
     * @return ?list<Entry> Null when the gate turns away an entry storage returned.
     * @throws OperationException
     */
    private function entriesIn(
        SearchRequest $request,
        ControlBag $controls,
        SubentryVisibility $subentries,
        WindowSpan $span,
        SearchResultGate $gate,
        HeldResponse $held,
        ReadDeadline $deadline,
    ): ?array {
        if ($span->length() === 0) {
            return [];
        }
        $stream = $this->backend->search(
            $request,
            $subentries,
            $controls,
            new SearchReadOptions(
                limits: $deadline->limitsLeft($this->limits),
                slice: new PageSlice(
                    $span->length(),
                    PageCursor::afterSorted($span->first - 1),
                    $deadline->at,
                ),
            ),
        );
        $entries = [];

        foreach ($stream->entries() as $entry) {
            $visible = $gate->admit($entry);
            if ($visible === null) {
                return null;
            }
            if (!$held->hold($visible)) {
                $held->refuse($visible);
            }
            $entries[] = $visible;

            if (count($entries) === $span->length()) {
                break;
            }
        }

        return $entries;
    }
}
