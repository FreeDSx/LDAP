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

namespace FreeDSx\Ldap\Server\Paging;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponse;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponses;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission\SearchResultGate;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission\SearchResultGateFactory;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Search\ServerSearchTrait;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedEntry;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageSlice;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchReadOptions;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use Generator;

/**
 * Fills one page of a paged search from as many bounded reads as it takes.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class PageFiller
{
    use ServerSearchTrait;

    /**
     * The most candidates one widened read examines when no page size cap bounds it.
     */
    private const WIDEST_SLICE_WITHOUT_A_PAGE_CAP = 1_000;

    public function __construct(
        private ReadBackendInterface $backend,
        private SearchResultGateFactory $gateFactory,
        private HeldResponses $heldResponses,
        private SearchLimits $limits = new SearchLimits(),
    ) {}

    /**
     * Fills one page from where the session it resumes left off, reading bounded slices to their end.
     *
     * @throws OperationException
     */
    public function fill(
        PagingRequest $pagingRequest,
        LdapMessageRequest $message,
        TokenInterface $token,
        ?PagingSession $resuming,
    ): CollectedPage {
        $request = $pagingRequest->getSearchRequest();
        $page = $this->startPage(
            $pagingRequest,
            $resuming?->cursor(),
            $resuming?->keepsWindows() ?? false,
        );
        // The window the walk kept stays held while this page fills, and no retry of the page gives it back.
        $held = $this->heldResponses->start(
            $message,
            $resuming?->keptReservation(),
        );
        $budget = $this->budgetFor($request);
        $gate = $this->gateFactory->forRequest(
            $request,
            $token,
        );
        $attributes = $this->attributesForRead(
            $request,
            $gate,
        );
        $exhausted = false;
        $hasFurtherMatch = false;

        while (!$exhausted) {
            $isFilling = $page->hasCapacity();

            // A full page only overflows the size limit if a further match exists
            if (!$isFilling && !$page->mayExceedSizeLimit()) {
                break;
            }

            $entries = $this->readSlice(
                $pagingRequest,
                $page->nextSlice($isFilling, $budget->deadline()),
                $budget->remainingLookthrough(),
                $attributes,
            )->fetched();

            $end = $this->collectSlice(
                $entries,
                $page,
                $isFilling,
                $gate,
                $held,
            );

            // The stream was abandoned mid-slice and can say nothing about where it stopped.
            if ($end === SliceEnd::FurtherMatch) {
                $hasFurtherMatch = true;

                break;
            }

            // The page ends early with what it holds and resumes from the last entry it placed, as RFC 2696 allows.
            if ($end === SliceEnd::OutOfRoom) {
                break;
            }

            // The page took what it could and resumes from the last entry it placed.
            if ($end !== SliceEnd::Complete) {
                $page->abandonSlice($end);

                continue;
            }

            // A stream that reports nothing cannot be resumed, so the result has to be taken as finished.
            $read = $entries->getReturn();
            $exhausted = $read?->isExhausted() ?? true;
            $page->advanceTo($read?->cursor);
            $page->readCandidates($read->rows ?? 0);
            $budget->spend($read->rows ?? 0);
        }

        return $page->collected(
            $exhausted,
            $hasFurtherMatch,
            $held,
        );
    }

    /**
     * Adds what this identity may see, reporting why the read stopped.
     *
     * @param Generator<int, FetchedEntry, mixed, mixed> $entries
     * @throws OperationException
     */
    private function collectSlice(
        Generator $entries,
        FillingPage $page,
        bool $isFilling,
        SearchResultGate $gate,
        HeldResponse $held,
    ): SliceEnd {
        $unheld = null;

        try {
            foreach ($entries as $fetched) {
                $kept = $gate->admit($fetched->entry);

                if ($kept === null) {
                    continue;
                }

                if (!$isFilling) {
                    return SliceEnd::FurtherMatch;
                }

                if (!$page->hasCapacity()) {
                    return SliceEnd::PageFull;
                }

                if (!$page->canPlace($fetched->cursor)) {
                    return SliceEnd::Unplaceable;
                }

                if (!$held->hold($kept)) {
                    $unheld = $kept;

                    break;
                }

                $page->add(
                    $kept,
                    $fetched->cursor,
                );
            }
        } catch (OperationException $e) {
            // Reading on past a full page can exhaust the lookthrough
            if (!$isFilling || $page->hasCapacity() || $e->getCode() !== ResultCode::ADMIN_LIMIT_EXCEEDED) {
                throw $e;
            }

            return SliceEnd::PageFull;
        }

        if ($unheld !== null) {
            return $this->outOfRoom(
                $page,
                $held,
                $unheld,
            );
        }

        return SliceEnd::Complete;
    }

    /**
     * A page with no room for its next entry ends with what it holds, or is refused when it holds nothing yet.
     *
     * @throws OperationException
     */
    private function outOfRoom(
        FillingPage $page,
        HeldResponse $held,
        Entry $entry,
    ): SliceEnd {
        if ($page->isEmpty()) {
            $held->refuse($entry);
        }

        return SliceEnd::OutOfRoom;
    }

    private function startPage(
        PagingRequest $pagingRequest,
        ?PageCursor $resumeFrom,
        bool $keepsWindow,
    ): FillingPage {
        $sizeLimit = $this->effectiveLimit(
            $pagingRequest->getSearchRequest()->getSizeLimit(),
            $this->limits->maxSearchSize(),
        );

        // Deliberate: the size limit bounds each page rather than the whole paged operation.
        $collectCap = $this->effectiveLimit(
            $this->effectiveLimit(
                $pagingRequest->getSize(),
                $this->limits->maxSearchPageSize(),
            ),
            $sizeLimit,
        );

        return new FillingPage(
            $collectCap > 0
                ? $collectCap
                : null,
            $sizeLimit,
            $this->widestSlice(),
            $resumeFrom,
            $keepsWindow,
        );
    }

    private function widestSlice(): int
    {
        $pageCap = $this->limits->maxSearchPageSize();

        return $pageCap > 0
            ? $pageCap
            : self::WIDEST_SLICE_WITHOUT_A_PAGE_CAP;
    }

    private function budgetFor(SearchRequest $request): PageBudget
    {
        return PageBudget::of(
            $this->effectiveLimit(
                $request->getTimeLimit(),
                $this->limits->maxSearchTimeLimit(),
            ),
            $this->limits->effectivePagedLookthrough(),
        );
    }

    /**
     * @throws OperationException
     */
    private function readSlice(
        PagingRequest $pagingRequest,
        PageSlice $slice,
        int $lookthrough,
        SearchAttributes $attributes,
    ): EntryStream {
        return $this->backend->search(
            $pagingRequest->getSearchRequest(),
            $this->subentryVisibility(
                $pagingRequest->controls(),
                $pagingRequest->getSearchRequest(),
            ),
            $pagingRequest->controls(),
            new SearchReadOptions(
                limits: new SearchLimits(
                    maxSearchTimeLimit: $this->limits->maxSearchTimeLimit(),
                    maxSearchLookthrough: $lookthrough,
                    maxLinkedValues: $this->limits->maxLinkedValues(),
                ),
                slice: $slice,
                attributes: $attributes,
            ),
        );
    }
}
