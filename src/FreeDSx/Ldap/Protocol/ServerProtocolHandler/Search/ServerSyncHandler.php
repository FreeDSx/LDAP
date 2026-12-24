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

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\Sync\SyncDoneControl;
use FreeDSx\Ldap\Control\Sync\SyncRequestControl;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncRefreshDelete;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncRefreshPresent;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\Response\Cancellation;
use FreeDSx\Ldap\Protocol\Queue\Response\QueueWriterConfig;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerProtocolHandlerInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\JournalLapsedException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OperationSignalledException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\JournalPosition;
use FreeDSx\Ldap\Server\Operation\SearchOperationResult;
use FreeDSx\Ldap\Server\ReadDeadline;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Sync\Provider\Access\SyncAccessGuard;
use FreeDSx\Ldap\Sync\Provider\Access\SyncAudienceFactory;
use FreeDSx\Ldap\Sync\Provider\Cookie\SyncCheckpoints;
use FreeDSx\Ldap\Sync\Provider\Cookie\SyncCookie;
use FreeDSx\Ldap\Sync\Provider\Result\SyncEnding;
use FreeDSx\Ldap\Sync\Provider\Source\SyncBaseLocator;
use FreeDSx\Ldap\Sync\Provider\Source\SyncPersistStreamer;
use FreeDSx\Ldap\Sync\Provider\Source\SyncQuery;
use FreeDSx\Ldap\Sync\Provider\Source\SyncReadGuard;
use FreeDSx\Ldap\Sync\Provider\Source\SyncRefresher;
use Generator;

/**
 * Serves RFC 4533 content-synchronization (refreshOnly and refreshAndPersist) from the change journal.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class ServerSyncHandler implements ServerProtocolHandlerInterface
{
    use ServerSearchTrait;

    /**
     * The only values RFC 4533 §3.5.2 permits a Sync request to carry.
     */
    private const PERMITTED_DEREF_VALUES = [
        SearchRequest::DEREF_NEVER,
        SearchRequest::DEREF_FINDING_BASE_OBJECT,
    ];

    public function __construct(
        private readonly SyncAccessGuard $access,
        private readonly SyncAudienceFactory $audiences,
        private readonly SyncRefresher $refresher,
        private readonly SyncCheckpoints $checkpoints,
        private readonly SyncPersistStreamer $streamer,
        private readonly ClockInterface $clock,
        private readonly SyncBaseLocator $bases,
        private readonly ?Dn $requestedBase,
    ) {}

    /**
     * @throws OperationException
     */
    public function handleRequest(
        LdapMessageRequest $message,
        TokenInterface $token,
    ): ResponseStream {
        $request = $this->getSearchRequestFromMessage($message);
        $deadline = ReadDeadline::after(
            $request->getTimeLimit(),
            $this->clock,
        );
        $control = $this->syncRequestControl($message);
        $mode = $control->getMode();
        $this->assertModeSupported($mode);
        $this->assertDereferenceAliasesSupported($request);

        $baseDn = $this->assertBaseDnProvided($request);
        $this->access->assertServedTo(
            $request,
            $baseDn,
            $token,
        );
        $messageId = $message->getMessageId();
        $head = $this->checkpoints->head();

        // Both read after the head, which leaves any change to the base or the policy they miss in the journal past it.
        $base = $this->bases->anchor(
            $request,
            $this->requestedBase ?? $baseDn,
        );
        $audience = $this->audiences->forRequest(
            $request,
            $token,
            $mode === SyncRequestControl::MODE_REFRESH_AND_PERSIST,
        );
        $contentKey = SyncCookie::contentKey(
            $request,
            $token,
            $audience->credentials->marker(),
        );
        $cancellation = new Cancellation();
        $query = new SyncQuery(
            $this->access->scopeFor($request),
            $base,
            $request,
            $audience,
            $messageId,
            $contentKey,
            $cancellation,
            $message->controls()->has(Control::OID_PROXY_AUTHORIZATION),
        );
        $sinceSeq = $this->resumable(
            $this->checkpoints->resumeFrom(
                $control,
                $contentKey,
            ),
            $head,
            $query,
            $deadline,
        );
        $state = new SearchResultState();

        $entries = $this->limited(
            $sinceSeq === null
                ? $this->fullRefresh(
                    $message,
                    $query,
                )
                : $this->refresher->refreshSince(
                    $sinceSeq,
                    $head->seq,
                    $query,
                    $deadline,
                ),
            $state,
            $request->getSizeLimit(),
            $deadline,
        );
        $cookie = $this->checkpoints->cookieAt(
            $head,
            $contentKey,
        );
        $outcome = fn(): SearchOperationResult => SearchOperationResult::success(
            $message,
            $state->entriesReturned,
        );

        // A delete phase only for an incremental sync that sent explicit deletes; a full refresh is a present phase.
        $refreshDeletes = $sinceSeq !== null;

        if ($mode === SyncRequestControl::MODE_REFRESH_AND_PERSIST) {
            $boundary = $sinceSeq === null
                ? new SyncRefreshPresent(
                    true,
                    $cookie,
                )
                : new SyncRefreshDelete(
                    true,
                    $cookie,
                );

            return ResponseStream::streaming(
                SyncEnding::endOnLapse(
                    $this->refreshThen(
                        $entries,
                        $this->concat(
                            [new LdapMessageResponse(
                                $messageId,
                                $boundary,
                            )],
                            $this->streamer->stream(
                                $head,
                                $query,
                            ),
                        ),
                        $cancellation,
                        $state,
                        $messageId,
                        $refreshDeletes,
                    ),
                    $messageId,
                ),
                $outcome,
                // Each change and keepalive flushes immediately and polls after each, refusing anything but a signal.
                new QueueWriterConfig(
                    signalInterval: 1,
                    flushPerMessage: true,
                    persistent: true,
                ),
                $cancellation,
            );
        }

        return ResponseStream::streaming(
            SyncEnding::endOnLapse(
                $this->refreshThen(
                    $entries,
                    [new LdapMessageResponse(
                        $messageId,
                        new SearchResultDone(ResultCode::SUCCESS),
                        new SyncDoneControl(
                            $cookie,
                            $refreshDeletes,
                        ),
                    )],
                    $cancellation,
                    $state,
                    $messageId,
                    $refreshDeletes,
                ),
                $messageId,
            ),
            $outcome,
            QueueWriterConfig::polled(),
            $cancellation,
        );
    }

    /**
     * The seq to resume after, or null when a group deciding credentials changed past it.
     *
     * @throws OperationException
     */
    private function resumable(
        ?int $sinceSeq,
        JournalPosition $head,
        SyncQuery $query,
        ReadDeadline $deadline,
    ): ?int {
        if ($sinceSeq === null) {
            return null;
        }

        try {
            $areGroupsChanged = $query->audience->credentials->areGroupsChanged(
                $sinceSeq,
                $head->seq,
                new SyncReadGuard(
                    $query->cancellation,
                    $deadline,
                ),
            );
        } catch (JournalLapsedException) {
            return null;
        }

        return $areGroupsChanged
            ? null
            : $sinceSeq;
    }

    /**
     * @param iterable<LdapMessageResponse> ...$streams
     * @return Generator<LdapMessageResponse>
     */
    private function concat(iterable ...$streams): Generator
    {
        foreach ($streams as $stream) {
            yield from $stream;
        }
    }

    /**
     * The refresh then its tail, or the ending a signal or the size limit during the refresh calls for.
     *
     * @param Generator<LdapMessageResponse> $refresh
     * @param iterable<LdapMessageResponse> $tail
     * @return Generator<LdapMessageResponse>
     */
    private function refreshThen(
        Generator $refresh,
        iterable $tail,
        Cancellation $cancellation,
        SearchResultState $state,
        int $messageId,
        bool $refreshDeletes,
    ): Generator {
        try {
            foreach ($refresh as $response) {
                yield $response;

                if ($cancellation->isSignalled()) {
                    break;
                }
            }
        } catch (OperationSignalledException $e) {
            // A read that saw the signal before sending anything more stops here, and the signal decides the ending.
            if (!$cancellation->holdsSignal()) {
                throw $e;
            }
        }

        yield from $this->refreshEnding(
            $tail,
            $cancellation,
            $state,
            $messageId,
            $refreshDeletes,
        );
    }

    /**
     * The tail, or in its place the ending a signal or the size limit during the refresh calls for.
     *
     * @param iterable<LdapMessageResponse> $tail
     * @return iterable<LdapMessageResponse>
     */
    private function refreshEnding(
        iterable $tail,
        Cancellation $cancellation,
        SearchResultState $state,
        int $messageId,
        bool $refreshDeletes,
    ): iterable {
        $signal = $cancellation->signal();

        // Abandon and Unbind carry no response; a cookie here would claim entries the consumer has not received.
        if ($signal !== null) {
            return $cancellation->isCanceled()
                ? SyncEnding::canceled(
                    $messageId,
                    $signal->getMessageId(),
                    null,
                    $refreshDeletes,
                )
                : [];
        }

        return $state->resultCode === ResultCode::SIZE_LIMIT_EXCEEDED
            ? [SyncEnding::sizeLimited($messageId)]
            : $tail;
    }

    /**
     * @throws OperationException
     */
    private function assertModeSupported(int $mode): void
    {
        if ($mode !== SyncRequestControl::MODE_REFRESH_ONLY && $mode !== SyncRequestControl::MODE_REFRESH_AND_PERSIST) {
            throw new OperationException(
                'The requested content synchronization mode is not supported.',
                ResultCode::UNWILLING_TO_PERFORM,
            );
        }
    }

    /**
     * @throws OperationException
     */
    private function assertDereferenceAliasesSupported(SearchRequest $request): void
    {
        if (!in_array($request->getDereferenceAliases(), self::PERMITTED_DEREF_VALUES, true)) {
            throw new OperationException(
                'The alias dereferencing value requested cannot accompany a content synchronization request.',
                ResultCode::PROTOCOL_ERROR,
            );
        }
    }

    /**
     * Empty/unknown cookie: every in-scope live entry as an add.
     *
     * @return Generator<LdapMessageResponse>
     */
    private function fullRefresh(
        LdapMessageRequest $message,
        SyncQuery $query,
    ): Generator {
        $results = $this->refresher->refresh(
            $query,
            // Sync does not support the sort control, which leaves a non-critical one ignored.
            $this->controlsForBackend(
                $message,
                null,
            ),
        );

        foreach ($results as $result) {
            yield new LdapMessageResponse(
                $message->getMessageId(),
                $result->entry,
                $result->control,
            );
        }
    }

    /**
     * The refresh's responses held to the consumer's size and time limits, counting its entries for the result.
     *
     * @param Generator<LdapMessageResponse> $responses
     * @return Generator<LdapMessageResponse>
     *
     * @throws OperationException
     */
    private function limited(
        Generator $responses,
        SearchResultState $state,
        int $sizeLimit,
        ReadDeadline $deadline,
    ): Generator {
        foreach ($responses as $response) {
            // A coalesced delete set is an intermediate response, not one of the entries the limit and result count.
            if (!$response->getResponse() instanceof SearchResultEntry) {
                yield $response;

                continue;
            }

            if ($sizeLimit > 0 && $state->entriesReturned >= $sizeLimit) {
                $state->resultCode = ResultCode::SIZE_LIMIT_EXCEEDED;

                return;
            }
            $state->entriesReturned++;

            yield $response;
        }

        // RFC 4533 §3.5.4 holds the refresh to the time limit through the message that ends it.
        $deadline->assertNotPassed();
    }

    /**
     * @throws OperationException
     */
    private function syncRequestControl(LdapMessageRequest $message): SyncRequestControl
    {
        $control = $message->controls()->get(Control::OID_SYNC_REQUEST);

        if (!$control instanceof SyncRequestControl) {
            throw new OperationException(
                'The sync request control was expected, but not received.',
                ResultCode::PROTOCOL_ERROR,
            );
        }

        return $control;
    }
}
