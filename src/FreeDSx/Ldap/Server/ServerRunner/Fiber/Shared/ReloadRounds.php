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

/**
 * The reload rounds that a pool asks for and its workers follow.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ReloadRounds
{
    public function __construct(private readonly ProcessCounters $counters) {}

    /**
     * The newest round that has come this far in any process.
     */
    public function newest(ReloadStep $step): int
    {
        return $this->counters->highest($step->counter());
    }

    public function record(
        ReloadStep $step,
        int $round,
    ): void {
        $this->counters->set(
            $step->counter(),
            $round,
        );
    }

    /**
     * Only for the pool itself since two processes could open the same round.
     */
    public function request(): void
    {
        $round = $this->newest(ReloadStep::Requested);
        // A worker that has begun the round may have read the configuration before this request was made.
        if ($this->newest(ReloadStep::Begun) < $round) {
            return;
        }

        $this->record(
            ReloadStep::Requested,
            $round + 1,
        );
    }

    /**
     * Has the pool request a round, for a process that may not do so itself.
     */
    public function ask(): void
    {
        $this->counters->increment(Counter::AskedReload);
    }

    /**
     * How many times any process has asked the pool for a round.
     */
    public function asked(): int
    {
        return $this->counters->total(Counter::AskedReload);
    }
}
