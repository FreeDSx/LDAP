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
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeStream;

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
    public function __construct(private ChangeStream $stream) {}

    public function latestSeq(): int
    {
        return $this->stream->latestSeq();
    }

    /**
     * Whether the journal still holds every change after the seq.
     */
    public function retainsSince(int $seq): bool
    {
        return $this->stream->retainsSince($seq);
    }

    /**
     * The seq the sync resumes after, or null when it must refresh in full.
     */
    public function resumeFrom(
        SyncRequestControl $control,
        string $contentKey,
        int $latestSeq,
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

        if (!$decoded->origin->equals($this->stream->origin()) || $decoded->seq > $latestSeq) {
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

        // A cookie lapsed past the trim horizon would miss pruned changes and gets a full refresh.
        if (!$this->stream->retainsSince($decoded->seq)) {
            return null;
        }

        return $decoded->seq;
    }

    /**
     * The encoded cookie for the content sent through the seq.
     */
    public function cookieAt(
        int $seq,
        string $contentKey,
    ): string {
        return (new SyncCookie(
            $this->stream->origin(),
            $seq,
            $contentKey,
            $this->stream->generation(),
        ))->encode();
    }
}
