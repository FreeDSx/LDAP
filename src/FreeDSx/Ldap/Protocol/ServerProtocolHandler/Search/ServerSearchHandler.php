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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Response\Cancellation;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission\SearchResultGate;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission\SearchResultGateFactory;
use FreeDSx\Ldap\Protocol\Queue\Response\QueueWriterConfig;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerProtocolHandlerInterface;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\AccessControl\Withheld\WithheldSortKeyFilter;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchReadOptions;
use FreeDSx\Ldap\Server\Operation\SearchOperationResult;
use FreeDSx\Ldap\Server\PasswordPolicy\EffectivePolicyAttribute;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use Generator;

/**
 * Handles search request logic.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ServerSearchHandler implements ServerProtocolHandlerInterface
{
    use ServerSearchTrait;

    public function __construct(
        private readonly ReadBackendInterface $backend,
        private readonly SearchResultGateFactory $gateFactory,
        private readonly Schema $schema,
        private readonly WithheldSortKeyFilter $withheldSortKeys,
        private readonly EffectivePolicyAttribute $effectivePolicy,
        private readonly SearchLimits $limits = new SearchLimits(),
    ) {}

    /**
     * @inheritDoc
     */
    public function handleRequest(
        LdapMessageRequest $message,
        TokenInterface $token,
    ): ResponseStream {
        $request = $this->getSearchRequestFromMessage($message);
        $state = new SearchResultState();
        $cancellation = new Cancellation();

        $this->assertBaseDnProvided($request);

        $sortControl = $this->sortingControl($message);
        $sortResponse = $sortControl === null
            ? null
            : $this->sortResultThenStrip(
                $sortControl,
                $this->schema,
                $this->withheldSortKeys,
                $token,
            );

        $refusal = $this->refuseUnsortableCriticalSearch(
            $message,
            $sortControl,
            $sortResponse,
        );

        if ($refusal !== null) {
            return $refusal;
        }

        $gate = $this->gateFactory->forRequest(
            $request,
            $token,
        );
        $backendResult = $this->backend->search(
            $request,
            $this->subentryVisibility(
                $message->controls(),
                $request,
            ),
            $this->controlsForBackend(
                $message,
                $sortResponse,
            ),
            new SearchReadOptions(
                limits: $this->limits,
                signal: $cancellation,
                attributes: $this->attributesForRead(
                    $request,
                    $gate,
                ),
            ),
        );

        $searchResult = SearchResult::makeSuccessResult(
            $this->effectivePolicy->addTo(
                $this->filteredEntryStream(
                    $backendResult,
                    $request,
                    $state,
                    $gate,
                ),
                $request,
                $token,
            ),
            $state,
        );

        $responseControls = $sortResponse !== null
            ? [$sortResponse]
            : [];

        return ResponseStream::streaming(
            $this->buildResponseStream(
                $searchResult,
                $message->getMessageId(),
                $cancellation,
                ...$responseControls,
            ),
            static fn(): SearchOperationResult => SearchOperationResult::success(
                $message,
                $state->entriesReturned,
            ),
            QueueWriterConfig::polled(),
            $cancellation,
        );
    }

    /**
     * Streams filtered + attribute-projected entries from the backend.
     *
     * @return Generator<Entry>
     */
    private function filteredEntryStream(
        EntryStream $backend,
        SearchRequest $request,
        SearchResultState $state,
        SearchResultGate $gate,
    ): Generator {
        $sizeLimit = $this->effectiveLimit(
            $request->getSizeLimit(),
            $this->limits->maxSearchSize(),
        );
        $emitted = 0;

        foreach ($backend->entries() as $entry) {
            $returned = $gate->admit($entry);

            if ($returned === null) {
                continue;
            }

            // A further match past the cap proves overflow: signal without emitting it.
            if ($sizeLimit > 0 && $emitted >= $sizeLimit) {
                $state->resultCode = ResultCode::SIZE_LIMIT_EXCEEDED;

                return;
            }

            yield $returned;
            $emitted++;
            $state->entriesReturned++;
        }
    }
}
