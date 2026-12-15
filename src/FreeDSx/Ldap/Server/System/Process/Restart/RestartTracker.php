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

namespace FreeDSx\Ldap\Server\System\Process\Restart;

/**
 * Follows one restarted task's starts and ends, and the wait each new start must serve under the policy.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class RestartTracker
{
    private bool $hasStarted = false;

    private int $restarts = 0;

    private int $earlyEnds = 0;

    private float $delay = 0.0;

    public function __construct(private readonly RestartPolicy $policy) {}

    /**
     * Records a start, counting it as a restart unless it is the first.
     */
    public function started(): void
    {
        if ($this->hasStarted) {
            $this->restarts++;
        }

        $this->hasStarted = true;
    }

    /**
     * Records an end after the given run, returning the seconds to wait before the next start.
     */
    public function ended(int $ranForMilliseconds): float
    {
        $this->earlyEnds = $this->policy->earlyEndsAfter(
            $this->earlyEnds,
            $ranForMilliseconds,
        );
        $this->delay = $this->policy->delayFor($this->earlyEnds);

        return $this->delay;
    }

    /**
     * How many times the task was started again, 0 until it is.
     */
    public function restarts(): int
    {
        return $this->restarts;
    }

    /**
     * How many runs in a row ended soon after starting.
     */
    public function earlyEnds(): int
    {
        return $this->earlyEnds;
    }

    /**
     * The seconds the latest end called for waiting.
     */
    public function delay(): float
    {
        return $this->delay;
    }
}
