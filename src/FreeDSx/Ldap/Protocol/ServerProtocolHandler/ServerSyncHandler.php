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

namespace FreeDSx\Ldap\Protocol\ServerProtocolHandler;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\Sync\SyncDoneControl;
use FreeDSx\Ldap\Control\Sync\SyncRequestControl;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncRefreshDelete;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncRefreshPresent;
use FreeDSx\Ldap\Operation\Response\SyncInfoMessage;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\Response\Cancellation;
use FreeDSx\Ldap\Protocol\Queue\Response\QueueWriterConfig;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Server\Operation\SearchOperationResult;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Sync\Provider\Access\SyncAccessGuard;
use FreeDSx\Ldap\Sync\Provider\Cookie\SyncCheckpoints;
use FreeDSx\Ldap\Sync\Provider\Cookie\SyncCookie;
use FreeDSx\Ldap\Sync\Provider\Result\SyncEnding;
use FreeDSx\Ldap\Sync\Provider\Source\SyncPersistStreamer;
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
        private readonly SyncRefresher $refresher,
        private readonly SyncCheckpoints $checkpoints,
        private readonly SyncPersistStreamer $streamer,
    ) {}

    /**
     * @throws OperationException
     */
    public function handleRequest(
        LdapMessageRequest $message,
        TokenInterface $token,
    ): ResponseStream {
        $request = $this->getSearchRequestFromMessage($message);
        $control = $this->syncRequestControl($message);
        $mode = $control->getMode();
        $this->assertModeSupported($mode);
        $this->assertDereferenceAliasesSupported($request);

        $this->access->assertServedTo(
            $request,
            $this->assertBaseDnProvided($request),
            $token,
        );
        $scope = $this->access->scopeFor($request);
        $messageId = $message->getMessageId();
        $latestSeq = $this->checkpoints->latestSeq();
        $contentKey = SyncCookie::contentKey($request);
        $sinceSeq = $this->checkpoints->resumeFrom(
            $control,
            $contentKey,
            $latestSeq,
        );
        $state = new SearchResultState();

        $entries = $this->counted(
            $sinceSeq === null
                ? $this->fullRefresh(
                    $message,
                    $request,
                    $token,
                )
                : $this->refresher->refreshSince(
                    $sinceSeq,
                    $latestSeq,
                    $scope,
                    $request,
                    $token,
                    $messageId,
                ),
            $state,
        );
        $cookie = $this->checkpoints->cookieAt(
            $latestSeq,
            $contentKey,
        );
        $outcome = fn(): SearchOperationResult => SearchOperationResult::success(
            $message,
            $state->entriesReturned,
        );

        if ($mode === SyncRequestControl::MODE_REFRESH_AND_PERSIST) {
            $cancellation = new Cancellation();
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
                    $this->concat(
                        $this->withRefreshDone(
                            $entries,
                            $messageId,
                            $boundary,
                        ),
                        $this->streamer->stream(
                            $latestSeq,
                            $scope,
                            $request,
                            $token,
                            $messageId,
                            $cancellation,
                        ),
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

        // refreshDeletes: a delete phase (true) only for an incremental sync that sent explicit
        // deletes; a full refresh is a present phase (false) the consumer reconciles by absence.
        return ResponseStream::streaming(
            SyncEnding::endOnLapse(
                $this->withSyncDone(
                    $entries,
                    $messageId,
                    new SyncDoneControl($cookie, $sinceSeq !== null),
                ),
                $messageId,
            ),
            $outcome,
        );
    }

    /**
     * @param Generator<LdapMessageResponse> ...$streams
     * @return Generator<LdapMessageResponse>
     */
    private function concat(Generator ...$streams): Generator
    {
        foreach ($streams as $stream) {
            yield from $stream;
        }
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
     * @param Generator<LdapMessageResponse> $entries
     * @return Generator<LdapMessageResponse>
     */
    private function withSyncDone(
        Generator $entries,
        int $messageId,
        SyncDoneControl $doneControl,
    ): Generator {
        yield from $entries;

        yield new LdapMessageResponse(
            $messageId,
            new SearchResultDone(ResultCode::SUCCESS),
            $doneControl,
        );
    }

    /**
     * refreshAndPersist ends its refresh phase with a SyncInfo boundary instead of a SearchResultDone.
     *
     * @param Generator<LdapMessageResponse> $entries
     * @return Generator<LdapMessageResponse>
     */
    private function withRefreshDone(
        Generator $entries,
        int $messageId,
        SyncInfoMessage $boundary,
    ): Generator {
        yield from $entries;

        yield new LdapMessageResponse(
            $messageId,
            $boundary,
        );
    }

    /**
     * Empty/unknown cookie: every in-scope live entry as an add.
     *
     * @return Generator<LdapMessageResponse>
     */
    private function fullRefresh(
        LdapMessageRequest $message,
        SearchRequest $request,
        TokenInterface $token,
    ): Generator {
        $results = $this->refresher->refresh(
            $request,
            // Sync does not support the sort control, which leaves a non-critical one ignored.
            $this->controlsForBackend(
                $message,
                null,
            ),
            $token,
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
     * The responses as they go, counting the entries among them for the result.
     *
     * @param Generator<LdapMessageResponse> $responses
     * @return Generator<LdapMessageResponse>
     */
    private function counted(
        Generator $responses,
        SearchResultState $state,
    ): Generator {
        foreach ($responses as $response) {
            // A coalesced delete set is an intermediate response and not one of the entries the result reports.
            if ($response->getResponse() instanceof SearchResultEntry) {
                $state->entriesReturned++;
            }

            yield $response;
        }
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
