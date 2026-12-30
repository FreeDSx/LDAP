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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared;

use FreeDSx\Ldap\Server\ServerRunner\Worker\ReloadRoundsInterface;

/**
 * The reload rounds that a pool asks for and its workers follow.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SharedReloadRounds implements ReloadRoundsInterface
{
    public function __construct(private readonly ProcessCounters $counters) {}

    public function requested(): int
    {
        return $this->counters->highest(Counter::RequestedReload);
    }

    /**
     * Only for the pool itself since two processes could open the same round.
     */
    public function request(): void
    {
        $round = $this->requested();
        // A worker that has begun the round may have read the configuration before this request was made.
        if ($this->counters->highest(Counter::BegunReload) < $round) {
            return;
        }

        $this->counters->set(
            Counter::RequestedReload,
            $round + 1,
        );
    }

    public function markBegun(int $round): void
    {
        $this->counters->set(
            Counter::BegunReload,
            $round,
        );
    }

    public function applied(): int
    {
        return $this->counters->highest(Counter::AppliedReload);
    }

    public function markApplied(int $round): void
    {
        $this->counters->set(
            Counter::AppliedReload,
            $round,
        );
    }

    public function startedWith(): int
    {
        return $this->counters->highest(Counter::StartedWithReload);
    }

    public function markStartedWith(int $round): void
    {
        $this->counters->set(
            Counter::StartedWithReload,
            $round,
        );
    }
}
