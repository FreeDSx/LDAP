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

namespace FreeDSx\Ldap\Protocol\ClientProtocolHandler;

use Closure;
use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Control\Sync\SyncDoneControl;
use FreeDSx\Ldap\Control\Sync\SyncRequestControl;
use FreeDSx\Ldap\Control\Sync\SyncStateControl;
use FreeDSx\Ldap\Exception\CancelRequestException;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Socket\Exception\ConnectionException;
use FreeDSx\Socket\Exception\WaitCancelledException;
use FreeDSx\Ldap\Operation\Request\SyncRequest;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncIdSet;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncNewCookie;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncRefreshDelete;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncRefreshPresent;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\ClientQueue;
use FreeDSx\Ldap\Search\Result\EntryResult;
use FreeDSx\Ldap\Search\Result\ReferralResult;
use FreeDSx\Ldap\Sync\Result\SyncEntryResult;
use FreeDSx\Ldap\Sync\Result\SyncIdSetResult;
use FreeDSx\Ldap\Sync\Result\SyncReferralResult;
use FreeDSx\Ldap\Sync\Session;

class ClientSyncHandler extends ClientBasicHandler
{
    use ClientSearchTrait;

    private SyncRequest $syncRequest;

    private SyncRequestControl $syncRequestControl;

    private Session $session;

    private ?Closure $syncEntryHandler = null;

    private ?Closure $syncReferralHandler = null;

    private ?Closure $syncIdSetHandler = null;

    private ?Closure $cookieHandler = null;

    private ?Closure $refreshDoneHandler = null;

    private ?Closure $refreshRequiredHandler = null;

    private ?Closure $syncIntermediateHandler = null;

    /**
     * The newest cookie of a refresh in progress, saved once the refresh-done handler has run.
     */
    private ?string $heldCookie = null;

    public function __construct(
        private readonly ClientQueue $queue,
        private readonly ClientOptions $options,
    ) {
        parent::__construct($this->queue);
    }

    /**
     * {@inheritDoc}
     */
    public function handleRequest(LdapMessageRequest $message): ?LdapMessageResponse
    {
        /** @var SearchRequest $request */
        $request = $message->getRequest();
        if ($request->getBaseDn() === null) {
            $request->setBaseDn($this->options->getBaseDn() ?? null);
        }

        return parent::handleRequest($message);
    }

    /**
     * {@inheritDoc}
     */
    public function handleResponse(
        LdapMessageRequest $messageTo,
        LdapMessageResponse $messageFrom,
    ): ?LdapMessageResponse {
        $this->initializeSync($messageTo);

        try {
            do {
                $searchDone = self::search(
                    $messageFrom,
                    $messageTo,
                    $this->queue,
                );
                $refreshRequired = $this->isRefreshRequired($searchDone);
                if ($refreshRequired) {
                    $messageTo = $this->reissue(
                        $messageTo,
                        $searchDone,
                    );
                    $messageFrom = $this->queue->sendMessage($messageTo)
                        ->getMessage($messageTo->getMessageId());
                }
            } while ($refreshRequired);
            $this->finishSync($searchDone);

            // Only a refresh required continues a sync, and any result other than success or a cancel is an error.
            return parent::handleResponse(
                $messageTo,
                $searchDone,
            );
        } catch (ConnectionException $e) {
            if (!$this->wasCancelHandled || $e instanceof WaitCancelledException) {
                throw $e;
            }
            // OpenLDAP ITS#6138 (https://www.openldap.com/lists/openldap-bugs/200906/msg00012.html):
            // a race between Cancel and Syncprov can tear down the connection as a side effect
            // of cancel.c setting o_abandon before o_cancel. The cancel was already sent, so
            // treat the connection loss as a successful cancellation.
            return new LdapMessageResponse(
                $messageTo->getMessageId(),
                new SearchResultDone(ResultCode::CANCELED),
            );
        } finally {
            $this->resetRequestHandlers();
        }
    }

    /**
     * We need to set up / verify the initial sync session and message handlers before starting the overall sync process.
     */
    private function initializeSync(LdapMessageRequest $messageTo): void
    {
        /** @var SyncRequest $searchRequest */
        $searchRequest = $messageTo->getRequest();
        $this->syncRequest = $searchRequest;
        $this->syncRequestControl = $messageTo->controls()
            ->getByClass(SyncRequestControl::class) ?? throw new RuntimeException(sprintf(
                'Expected a "%s", but there is none.',
                SyncRequestControl::class,
            ));

        $this->session = new Session(
            mode: $this->syncRequestControl->getMode(),
            cookie: $this->syncRequestControl->getCookie(),
        );

        // We override these with our own, so save them here for now.
        $this->syncEntryHandler = $this->syncRequest->getEntryHandler();
        $this->syncReferralHandler = $this->syncRequest->getReferralHandler();
        $this->syncIdSetHandler = $this->syncRequest->getIdSetHandler();
        $this->cookieHandler = $this->syncRequest->getCookieHandler();
        $this->refreshDoneHandler = $this->syncRequest->getRefreshDoneHandler();
        $this->refreshRequiredHandler = $this->syncRequest->getRefreshRequiredHandler();
        $this->syncIntermediateHandler = $this->syncRequest->getIntermediateResponseHandler();

        $this->syncRequest->useEntryHandler($this->processSyncEntry(...));
        $this->syncRequest->useReferralHandler($this->processSyncReferral(...));
        $this->syncRequest->useIntermediateResponseHandler($this->processIntermediateResponse(...));
    }

    /**
     * We wrap the handlers with our own at the start of the sync process. This cleans it up so the request has the
     * original handlers at the end of the process again.
     */
    private function resetRequestHandlers(): void
    {
        $this->syncRequest->useEntryHandler($this->syncEntryHandler);
        $this->syncRequest->useReferralHandler($this->syncReferralHandler);
        $this->syncRequest->useIntermediateResponseHandler($this->syncIntermediateHandler);
    }

    /**
     * RFC 4533 §3.8: the sync is sent again from the cookie the provider returned, or from none for a full refresh.
     */
    private function reissue(
        LdapMessageRequest $messageTo,
        LdapMessageResponse $searchDone,
    ): LdapMessageRequest {
        $cookie = $searchDone
            ->controls()
            ->getByClass(SyncDoneControl::class)
            ?->getCookie();
        // An empty cookie carries no state, and the reissued sync starts without one.
        $cookie = $cookie === ''
            ? null
            : $cookie;
        $this->syncRequestControl->setCookie($cookie);
        $this->session->resetRefreshState();
        $this->heldCookie = $cookie;
        $this->notifyRefreshRequired($cookie);

        return new LdapMessageRequest(
            $this->queue->generateId(),
            $this->syncRequest,
            ...$messageTo->controls()->toArray(),
        );
    }

    /**
     * RFC 4533 §3.3: a poll's refresh ends with its Sync Done, and a sync that failed saves no cookie.
     */
    private function finishSync(LdapMessageResponse $searchDone): void
    {
        /**
         * @var SearchResultDone $result
         */
        $result = $searchDone->getResponse();
        $syncDone = $searchDone->controls()
            ->getByClass(SyncDoneControl::class);
        if ($syncDone === null || $result->getResultCode() !== ResultCode::SUCCESS) {
            return;
        }

        $this->updateCookie($syncDone->getCookie());
        if ($this->session->getMode() !== Session::MODE_POLL || $this->session->isRefreshComplete()) {
            return;
        }

        try {
            $this->completeRefresh($syncDone->getRefreshDeletes());
        } catch (CancelRequestException) {
            // The poll has already ended, and a cancel from its refresh-done handler only keeps the cookie unsaved.
        }
    }

    private function processSyncEntry(EntryResult $entryResult): void
    {
        if ($this->syncEntryHandler !== null) {
            call_user_func(
                $this->syncEntryHandler,
                new SyncEntryResult($entryResult),
                $this->session,
            );
        }

        $this->updateStateCookie($entryResult->getMessage());
    }

    private function processSyncReferral(ReferralResult $referralResult): void
    {
        if ($this->syncReferralHandler !== null) {
            call_user_func(
                $this->syncReferralHandler,
                new SyncReferralResult($referralResult),
                $this->session,
            );
        }

        $this->updateStateCookie($referralResult->getMessage());
    }

    /**
     * A cookie in a result's state control covers that result, and is saved only once the result is handled.
     */
    private function updateStateCookie(LdapMessageResponse $message): void
    {
        $this->updateCookie(
            $message->controls()
                ->getByClass(SyncStateControl::class)
                ?->getCookie(),
        );
    }

    private function processIntermediateResponse(LdapMessageResponse $messageFrom): void
    {
        $response = $messageFrom->getResponse();

        if ($response instanceof SyncRefreshDelete) {
            $this->updateCookie($response->getCookie());
            if ($response->getRefreshDone()) {
                $this->completeRefresh(refreshDeletes: true);
            } else {
                $this->session->updatePhase(Session::PHASE_DELETE);
            }
        } elseif ($response instanceof SyncRefreshPresent) {
            $this->updateCookie($response->getCookie());
            if ($response->getRefreshDone()) {
                $this->completeRefresh(refreshDeletes: false);
            } else {
                $this->session->updatePhase(Session::PHASE_PRESENT)
                    ->markPresentPhase();
            }
        } elseif ($response instanceof SyncNewCookie) {
            $this->updateCookie($response->getCookie());
        } elseif ($response instanceof SyncIdSet) {
            if ($this->syncIdSetHandler instanceof Closure) {
                call_user_func(
                    $this->syncIdSetHandler,
                    new SyncIdSetResult($messageFrom),
                    $this->session,
                );
            }
            // RFC 4533 §3.3.2: the set's cookie is the state after its entries are synchronized.
            $this->updateCookie($response->getCookie());
        }
    }

    private function isRefreshRequired(LdapMessageResponse $response): bool
    {
        /** @var SearchResultDone $result */
        $result = $response->getResponse();

        return $result->getResultCode() === ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED;
    }

    /**
     * Mark the refresh complete, fire the refresh-done handler a consumer reconciles in, then save the held cookie.
     */
    private function completeRefresh(bool $refreshDeletes): void
    {
        // A refresh the client canceled part way has not applied everything it covers.
        if ($this->wasCancelHandled) {
            return;
        }
        $cookie = $this->heldCookie;
        $this->heldCookie = null;
        // The cookie handler only ever receives a cookie the session does not already hold.
        $this->session->updatePhase(null)->markRefreshComplete(
            $refreshDeletes,
            $cookie !== null && $cookie !== $this->session->getCookie(),
        );

        if ($this->refreshDoneHandler !== null) {
            call_user_func(
                $this->refreshDoneHandler,
                $this->session,
            );
        }

        if ($cookie !== null) {
            $this->saveCookie($cookie);
        }
    }

    /**
     * Fired before the re-issued sync sends anything.
     */
    private function notifyRefreshRequired(?string $cookie): void
    {
        if ($this->refreshRequiredHandler === null) {
            return;
        }

        call_user_func(
            $this->refreshRequiredHandler,
            $cookie,
        );
    }

    /**
     * Hold a cookie that arrives before the refresh completes, and save any other right away.
     */
    private function updateCookie(?string $cookie): void
    {
        // An empty cookie carries no state, as when OpenLDAP ends a poll that found no changes.
        if ($cookie === null || $cookie === '') {
            return;
        }
        // RFC 4533 §3.3.2: a refresh's cookie covers the deletes its present phase implies, applied once it is done.
        if (!$this->session->isRefreshComplete()) {
            $this->heldCookie = $cookie;

            return;
        }

        $this->saveCookie($cookie);
    }

    private function saveCookie(string $cookie): void
    {
        // After a cancel the client asked for, a cookie also covers the change whose handler stopped the sync.
        if ($this->wasCancelHandled || $this->session->getCookie() === $cookie) {
            return;
        }

        $this->syncRequestControl->setCookie($cookie);
        $this->session->updateCookie($cookie);

        if ($this->cookieHandler !== null) {
            call_user_func(
                $this->cookieHandler,
                $cookie,
            );
        }
    }
}
