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

namespace FreeDSx\Ldap\Sync;

use FreeDSx\Ldap\Control\Sync\SyncRequestControl;

/**
 * @api
 */
final class Session
{
    public const PHASE_DELETE = 0;

    public const PHASE_PRESENT = 1;

    public const MODE_POLL = SyncRequestControl::MODE_REFRESH_ONLY;

    public const MODE_LISTEN = SyncRequestControl::MODE_REFRESH_AND_PERSIST;

    private bool $refreshDeletes = false;

    private bool $presentPhase = false;

    private bool $refreshCookie = false;

    public function __construct(
        private readonly int $mode,
        private ?string $cookie,
        private ?int $phase = null,
        private bool $refreshComplete = false,
    ) {}

    /**
     * The cookie that represents this sync session.
     */
    public function getCookie(): ?string
    {
        return $this->cookie;
    }

    /**
     * The phase currently in progress for the sync session. One of:
     *
     *   - {@see self::PHASE_DELETE}
     *   - {@see self::PHASE_PRESENT}
     *
     * May return null if neither of those phases are currently active.
     */
    public function getPhase(): ?int
    {
        return $this->phase;
    }

    /**
     * The mode of the session. One of:
     *
     *   - {@see self::MODE_POLL}
     *   - {@see self::MODE_LISTEN}
     */
    public function getMode(): int
    {
        return $this->mode;
    }

    /**
     * Whether the initial refresh phase has completed. Once true, any later entries received are persist phase change
     * notifications rather than initial content.
     */
    public function isRefreshComplete(): bool
    {
        return $this->refreshComplete;
    }

    /**
     * Whether the refresh ended with a delete phase, which sends its deletes explicitly, once it is complete.
     */
    public function hasRefreshDeletes(): bool
    {
        return $this->refreshDeletes;
    }

    /**
     * Whether the refresh had a present phase, implying a delete for each entry it did not mention, once complete.
     */
    public function hasPresentPhase(): bool
    {
        return $this->presentPhase || !$this->refreshDeletes;
    }

    /**
     * Whether the completed refresh carried a new cookie, which reaches the cookie handler after the refresh-done one.
     */
    public function hasRefreshCookie(): bool
    {
        return $this->refreshCookie;
    }

    /**
     * @internal
     */
    public function updatePhase(?int $phase): self
    {
        $this->phase = $phase;

        return $this;
    }

    /**
     * @internal
     */
    public function markPresentPhase(): self
    {
        $this->presentPhase = true;

        return $this;
    }

    /**
     * @internal
     */
    public function markRefreshComplete(
        bool $refreshDeletes = false,
        bool $refreshCookie = false,
    ): self {
        $this->refreshComplete = true;
        $this->refreshDeletes = $refreshDeletes;
        $this->refreshCookie = $refreshCookie;

        return $this;
    }

    /**
     * @internal
     */
    public function resetRefreshState(): self
    {
        $this->phase = null;
        $this->refreshComplete = false;
        $this->refreshDeletes = false;
        $this->presentPhase = false;
        $this->refreshCookie = false;

        return $this;
    }

    /**
     * @internal
     */
    public function updateCookie(?string $cookie): self
    {
        $this->cookie = $cookie;

        return $this;
    }
}
