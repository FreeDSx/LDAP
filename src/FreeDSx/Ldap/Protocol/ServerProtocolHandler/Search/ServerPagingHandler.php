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

namespace FreeDSx\Ldap\Protocol\ServerProtocolHandler\Search;

use FreeDSx\Ldap\Control\PagingControl;
use FreeDSx\Ldap\Control\Sorting\SortingControl;
use FreeDSx\Ldap\Control\Sorting\SortingResponseControl;
use FreeDSx\Ldap\Entry\Entries;
use FreeDSx\Ldap\Exception\AnswerableExceptionInterface;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Response\Cancellation;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerProtocolHandlerInterface;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\AccessControl\MatchedDnFilter;
use FreeDSx\Ldap\Server\AccessControl\Withheld\WithheldSortKeyFilter;
use FreeDSx\Ldap\Server\Paging\CollectedPage;
use FreeDSx\Ldap\Server\Paging\PageFiller;
use FreeDSx\Ldap\Server\Paging\PagingRequest;
use FreeDSx\Ldap\Server\Paging\PagingResponse;
use FreeDSx\Ldap\Server\Paging\PagingSession;
use FreeDSx\Ldap\Server\Paging\PagingSessionTracker;
use FreeDSx\Ldap\Server\Operation\SearchOperationResult;
use FreeDSx\Ldap\Server\Operation\FailureAnswerTrait;
use FreeDSx\Ldap\Server\PasswordPolicy\EffectivePolicyAttribute;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Handles paged searches, resuming each from the session it left unfinished on the connection.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ServerPagingHandler implements ServerProtocolHandlerInterface
{
    use ServerSearchTrait;
    use FailureAnswerTrait;

    public function __construct(
        private readonly MatchedDnFilter $matchedDnFilter,
        private readonly PagingSessionTracker $sessions,
        private readonly Schema $schema,
        private readonly PageFiller $pageFiller,
        private readonly WithheldSortKeyFilter $withheldSortKeys,
        private readonly EffectivePolicyAttribute $effectivePolicy,
    ) {}

    /**
     * @inheritDoc
     * @throws ProtocolException
     */
    public function handleRequest(
        LdapMessageRequest $message,
        TokenInterface $token,
    ): ResponseStream {
        $sortControl = $this->sortingControl($message);
        $sortResponse = $sortControl === null
            ? null
            : $this->sortResultThenStrip(
                $sortControl,
                $this->schema,
                $this->withheldSortKeys,
                $token,
            );
        $pagingRequest = $this->makePagingRequest(
            $message,
            $sortResponse,
        );
        $session = $this->sessions->find($pagingRequest);
        $searchRequest = $pagingRequest->getSearchRequest();

        $response = null;
        $collected = null;
        $controls = [];
        $entriesReturned = 0;
        $failure = null;
        try {
            $this->assertBaseDnProvided($searchRequest);
            $this->assertSortIsSatisfiable(
                $sortControl,
                $sortResponse,
            );

            $collected = $this->collectPage(
                $pagingRequest,
                $message,
                $session,
                $token,
            );
            $response = $collected === null
                ? PagingResponse::makeFinal(new Entries())
                : $this->buildPagingResponse(
                    $collected,
                    $pagingRequest,
                    $session,
                    $token,
                );
            if ($response->isSizeLimitExceeded()) {
                $searchResult = SearchResult::makeSizeLimitResult($response->getEntries());
                $controls[] = new PagingControl(0, '');
            } else {
                $searchResult = SearchResult::makeSuccessResult($response->getEntries());
                $controls[] = new PagingControl(
                    $response->getRemaining(),
                    $response->getCookie(),
                );
            }
            $entriesReturned = $response->getEntries()->count();
        } catch (AnswerableExceptionInterface $e) {
            $failure = $this->answerFor($e) ?? throw $e;
            $matchedDn = $this->matchedDnFilter->filter(
                $failure->getMatchedDn(),
                $token,
            );
            $searchResult = SearchResult::makeErrorResult(
                $failure->getCode(),
                $matchedDn !== null
                    ? $matchedDn->toString()
                    : '',
                $failure->getDiagnostic(),
            );
            $controls[] = new PagingControl(
                0,
                $this->cookieAfterFailure(
                    $failure,
                    $session,
                ),
            );
        }

        $sortResult = $this->sortResponseAfter(
            $sortControl,
            $sortResponse,
            $failure,
        );
        if ($sortResult !== null) {
            $controls[] = $sortResult;
        }

        /**
         * Per Section 3 of RFC 2696:
         *
         *     If, for any reason, the server cannot resume a paged search operation
         *     for a client, then it SHOULD return the appropriate error in a
         *     searchResultDone entry. If this occurs, both client and server should
         *     assume the paged result set is closed and no longer resumable.
         *
         * If a search result is anything other than success, or the paging is complete, end the session it resumed.
         * A page refused as busy keeps it for the same cookie to be sent again once the server has room.
         */
        $resultCode = $searchResult->getState()->resultCode;
        $isClosed = ($response && $response->isComplete())
            || ($resultCode !== ResultCode::SUCCESS && $resultCode !== ResultCode::BUSY);
        if ($session !== null && $isClosed) {
            $this->sessions->end($session);
        }

        $outcome = $failure !== null
            ? SearchOperationResult::failure(
                $message,
                $failure,
            )
            : SearchOperationResult::success(
                $message,
                $entriesReturned,
            );

        // A page is pre-collected and bounded, so it is bulk-sent without mid-page cancel polling.
        return ResponseStream::of(
            $this->heldUntilWritten(
                $this->buildResponseStream(
                    $searchResult,
                    $message->getMessageId(),
                    new Cancellation(),
                    ...$controls,
                ),
                $collected?->held,
            ),
            $outcome,
        );
    }

    /**
     * RFC 2891 §2: a failed search omits the sort response, unless it failed on a critical sort it cannot honor.
     */
    private function sortResponseAfter(
        ?SortingControl $sortControl,
        ?SortingResponseControl $sortResponse,
        ?OperationException $failure,
    ): ?SortingResponseControl {
        if ($failure === null) {
            return $sortResponse;
        }
        if ($failure->getCode() !== ResultCode::UNAVAILABLE_CRITICAL_EXTENSION) {
            return null;
        }

        return $this->unsatisfiedCriticalSort(
            $sortControl,
            $sortResponse,
        );
    }

    /**
     * The cookie a failed page returns, which is its kept session's own when the page was only refused as busy.
     */
    private function cookieAfterFailure(
        OperationException $failure,
        ?PagingSession $session,
    ): string {
        if ($session === null || $failure->getCode() !== ResultCode::BUSY) {
            return '';
        }

        return $session->nextCookie();
    }

    /**
     * The page the request asks for, or null when it gives up its paged search.
     *
     * @throws OperationException
     * @throws ProtocolException
     */
    private function collectPage(
        PagingRequest $pagingRequest,
        LdapMessageRequest $message,
        ?PagingSession $session,
        TokenInterface $token,
    ): ?CollectedPage {
        if ($session !== null) {
            $this->sessions->assertSameSearch(
                $pagingRequest,
                $session,
            );
        }
        // A search started with a size of 0 is answered as an abandon, the only meaning RFC 2696 gives that size.
        if ($pagingRequest->isAbandonRequest()) {
            return null;
        }

        // The page is filled from the request just received, which a matching fingerprint vouches for.
        return $this->pageFiller->fill(
            $pagingRequest,
            $message,
            $token,
            $session,
        );
    }

    /**
     * @throws OperationException
     * @throws ProtocolException
     */
    private function buildPagingResponse(
        CollectedPage $collected,
        PagingRequest $pagingRequest,
        ?PagingSession $session,
        TokenInterface $token,
    ): PagingResponse {
        // Completed before the session is kept, as a failure must leave no session behind.
        $entries = new Entries(...$this->effectivePolicy->addTo(
            $collected->entries,
            $pagingRequest->getSearchRequest(),
            $token,
        ));

        if ($collected->isSizeLimitExceeded) {
            return PagingResponse::makeSizeLimitExceeded($entries);
        }

        // Without a position there is nothing to resume from, so the result has to be treated as finished.
        if ($collected->isResultExhausted || $collected->cursor === null) {
            return PagingResponse::makeFinal($entries);
        }

        return PagingResponse::make(
            $entries,
            $this->sessions->keep(
                $pagingRequest,
                $session,
                $collected->cursor,
            ),
        );
    }

    /**
     * @throws OperationException
     */
    private function makePagingRequest(
        LdapMessageRequest $message,
        ?SortingResponseControl $sortResponse,
    ): PagingRequest {
        return new PagingRequest(
            $this->getPagingControlFromMessage($message),
            $this->getSearchRequestFromMessage($message),
            $this->controlsForBackend(
                $message,
                $sortResponse,
            ),
        );
    }
}
