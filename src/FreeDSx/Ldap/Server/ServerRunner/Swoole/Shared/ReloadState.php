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

namespace FreeDSx\Ldap\Server\ServerRunner\Swoole\Shared;

use Swoole\Atomic;

/**
 * The reload rounds a pool's workers have asked for, begun and applied, kept in shared memory.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ReloadState
{
    private Atomic $requested;

    private Atomic $begun;

    private Atomic $applied;

    /**
     * Must be built before a pool forks, so every worker shares the same rounds.
     */
    public function __construct()
    {
        $this->requested = new Atomic();
        $this->begun = new Atomic();
        $this->applied = new Atomic();
    }

    /**
     * The newest round any worker has asked for.
     */
    public function requested(): int
    {
        return $this->requested->get();
    }

    /**
     * Joins the newest round while no worker has begun reading for it, and otherwise opens the next one.
     */
    public function request(): void
    {
        $round = $this->requested->get();
        // A worker that has begun the round may have read the configuration before this request was made.
        while ($this->begun->get() >= $round) {
            if ($this->requested->cmpset($round, $round + 1)) {
                return;
            }
            $round = $this->requested->get();
        }
    }

    /**
     * Records that a worker is about to read the configuration for a round.
     */
    public function markBegun(int $round): void
    {
        self::raise(
            $this->begun,
            $round,
        );
    }

    /**
     * The newest round any worker has applied.
     */
    public function applied(): int
    {
        return $this->applied->get();
    }

    /**
     * Records a round as applied, keeping the newest when workers finish out of order.
     */
    public function markApplied(int $round): void
    {
        self::raise(
            $this->applied,
            $round,
        );
    }

    /**
     * Raises a round counter to the given round, keeping the newest when workers race.
     */
    private static function raise(
        Atomic $counter,
        int $round,
    ): void {
        $current = $counter->get();
        while ($current < $round) {
            if ($counter->cmpset($current, $round)) {
                return;
            }
            $current = $counter->get();
        }
    }
}
