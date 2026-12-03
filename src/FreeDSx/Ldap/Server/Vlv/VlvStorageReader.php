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
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponse;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponses;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission\SearchResultGate;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerSearchTrait;
use FreeDSx\Ldap\Server\AccessControl\Read\ReadVerdict;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageSlice;
use FreeDSx\Ldap\Server\SearchLimits;

use function count;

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
    ): ?VlvWindow {
        $listSize = $this->placeableListSize(
            $request,
            $controls,
            $vlv->target,
            $gate,
        );
        if ($listSize === null) {
            return null;
        }
        $target = $this->targetIn(
            $vlv->target,
            $listSize,
        );
        $span = $vlv->spanAround(
            $target,
            $listSize,
            $this->effectiveLimit(
                $request->getSizeLimit(),
                $this->limits->maxSearchSize(),
            ),
        );
        $held = $this->heldResponses->start();
        $entries = $this->entriesIn(
            $request,
            $controls,
            $span,
            $gate,
            $held,
            $deadline,
        );

        // Only the walk accounts for a reload that changed what the identity sees while reading.
        return $entries !== null && $gate->admitsEveryMatch()
            ? new VlvWindow(
                new Entries(...$entries),
                $target,
                $listSize,
                $span->isSizeLimited,
                $held,
            )
            : null;
    }

    /**
     * The list's size, counted only once the target is known to be placeable without reading the list.
     *
     * @throws OperationException
     */
    private function placeableListSize(
        SearchRequest $request,
        ControlBag $controls,
        OffsetTarget|ValueTarget $target,
        SearchResultGate $gate,
    ): ?int {
        if (!$this->isPlaceable($controls, $target, $gate)) {
            return null;
        }

        return $this->backend->countMatches(
            $request,
            $this->subentryVisibility(
                $controls,
                $request,
            ),
            $controls,
            $this->limits,
        );
    }

    /**
     * Only a sorted list resumes by offset, and only a typedown key absent everywhere is placed without reading.
     */
    private function isPlaceable(
        ControlBag $controls,
        OffsetTarget|ValueTarget $target,
        SearchResultGate $gate,
    ): bool {
        $sort = $controls->get(Control::OID_SORTING);
        $isSorted = $sort instanceof SortingControl && $sort->getSortKeys() !== [];
        if (!$isSorted || !$gate->admitsEveryMatch()) {
            return false;
        }

        return $target instanceof OffsetTarget
            || $target->isConcealed
            || $gate->readVerdict($target->primaryKey->getAttribute()) === ReadVerdict::Deny;
    }

    /**
     * A typedown key absent on every entry is reached by the first entry, or past the end in reverse order.
     */
    private function targetIn(
        OffsetTarget|ValueTarget $target,
        int $listSize,
    ): int {
        if ($target instanceof OffsetTarget) {
            return $target->positionIn($listSize);
        }

        return $target->primaryKey->getUseReverseOrder()
            ? $listSize + 1
            : 1;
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
            $this->subentryVisibility(
                $controls,
                $request,
            ),
            $controls,
            $deadline->limitsLeft(),
            new PageSlice(
                $span->length(),
                PageCursor::afterSorted($span->first - 1),
                $deadline->at,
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
