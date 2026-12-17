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

namespace FreeDSx\Ldap\Sync\Provider\Cookie;

use FreeDSx\Ldap\Control\Sync\SyncRequestControl;
use FreeDSx\Ldap\Exception\MalformedSyncCookieException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\JournalPosition;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeStream;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;

use function hash_equals;

/**
 * Decides where a sync resumes from the cookie it presents, and issues the cookie for what it was sent.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SyncCheckpoints
{
    public function __construct(
        private ChangeStream $stream,
        private EventLogger $eventLogger = new EventLogger(null),
    ) {}

    /**
     * The journal's latest position.
     */
    public function head(): JournalPosition
    {
        return $this->stream->head();
    }

    /**
     * Whether a consumer at the position can be sent only what followed it, logging a history a restore took away.
     */
    public function canResumeFrom(JournalPosition $position): bool
    {
        if ($this->stream->recognizes($position)) {
            return $this->stream->retainsSince($position->seq);
        }

        // Asked after the miss, a prune that took the position in between is not mistaken for a restore.
        if (!$this->stream->retainsSince($position->seq)) {
            return false;
        }

        $this->eventLogger->record(
            ServerEvent::SyncHistoryDiverged,
            [EventContext::SEQ => $position->seq],
        );

        return false;
    }

    /**
     * The seq the sync resumes after, or null when it must refresh in full.
     */
    public function resumeFrom(
        SyncRequestControl $control,
        string $contentKey,
    ): ?int {
        $cookie = $control->getCookie();

        if ($cookie === null || $cookie === '' || $control->getReloadHint()) {
            return null;
        }

        try {
            $decoded = SyncCookie::decode($cookie);
        } catch (MalformedSyncCookieException) {
            return null;
        }

        if (!$decoded->origin->equals($this->stream->origin())) {
            return null;
        }

        // A rebuilt provider reissues the same seq numbering over different data.
        if (!hash_equals($decoded->generation, $this->stream->generation())) {
            return null;
        }

        // A cookie carries forward only for the search it was issued against (RFC 4533 §3.5).
        if (!hash_equals($decoded->content, $contentKey)) {
            return null;
        }

        // A cookie past the trim horizon, or from a history a restore took away, gets a full refresh.
        if (!$this->canResumeFrom($decoded->position())) {
            return null;
        }

        return $decoded->seq;
    }

    /**
     * The encoded cookie for the content sent through the position.
     */
    public function cookieAt(
        JournalPosition $position,
        string $contentKey,
    ): string {
        return (new SyncCookie(
            $this->stream->origin(),
            $position->seq,
            $contentKey,
            $this->stream->generation(),
            $position->token,
        ))->encode();
    }
}
