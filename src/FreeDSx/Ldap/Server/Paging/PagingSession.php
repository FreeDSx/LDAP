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

use FreeDSx\Ldap\Protocol\Queue\Budget\BudgetReservation;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\SortedWindow;

/**
 * An unfinished paged search, kept between pages as a fingerprint of its request and the place to resume from.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PagingSession
{
    private ?SortedWindow $heldWindow = null;

    private ?BudgetReservation $windowReservation = null;

    private bool $refusesWindows = false;

    public function __construct(
        private readonly string $fingerprint,
        private string $nextCookie,
        private PageCursor $cursor,
    ) {}

    public function fingerprint(): string
    {
        return $this->fingerprint;
    }

    /**
     * The cookie the client sends to resume the search.
     */
    public function nextCookie(): string
    {
        return $this->nextCookie;
    }

    /**
     * Where the next page starts.
     */
    public function cursor(): PageCursor
    {
        return $this->cursor;
    }

    /**
     * Moves past a filled page, to resume from its cursor under a new cookie.
     */
    public function advance(
        string $nextCookie,
        PageCursor $cursor,
    ): void {
        $this->nextCookie = $nextCookie;
        $this->cursor = $cursor;
    }

    /**
     * Whether its pages may keep sorted windows to resume within, until one reservation is refused.
     */
    public function keepsWindows(): bool
    {
        return !$this->refusesWindows;
    }

    /**
     * What the window it holds reserves, when it holds one.
     */
    public function keptReservation(): ?BudgetReservation
    {
        return $this->windowReservation;
    }

    /**
     * Whether the window is the one this session already holds the memory of.
     */
    public function holds(SortedWindow $window): bool
    {
        return $this->windowReservation !== null
            && $this->heldWindow === $window;
    }

    /**
     * Holds the memory a window takes until the session lets it go.
     */
    public function hold(
        SortedWindow $window,
        BudgetReservation $reservation,
    ): void {
        $this->heldWindow = $window;
        $this->windowReservation = $reservation;
    }

    /**
     * Lets go of the window held, if any.
     */
    public function release(): void
    {
        $this->heldWindow = null;
        $this->windowReservation = null;
    }

    /**
     * Stops keeping windows, letting go of the one held.
     */
    public function refuseWindows(): void
    {
        $this->release();
        $this->refusesWindows = true;
    }
}
