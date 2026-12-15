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

use FreeDSx\Ldap\Server\System\Clock\ExponentialBackoff;

/**
 * Decides how long something that keeps ending soon after it starts waits before it starts again.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class RestartPolicy
{
    /**
     * @param int $earlyEndMilliseconds An end within this many milliseconds of starting counts as an early end.
     */
    public function __construct(
        private ExponentialBackoff $delays,
        private int $earlyEndMilliseconds,
    ) {}

    /**
     * How many ends in a row came soon after their start, counting the one that just ran for the given time.
     */
    public function earlyEndsAfter(
        int $earlyEnds,
        int $ranForMilliseconds,
    ): int {
        return $ranForMilliseconds < $this->earlyEndMilliseconds
            ? $earlyEnds + 1
            : 0;
    }

    /**
     * The wait before starting again, doubling with each early end in a row and none after a long run.
     */
    public function delayFor(int $earlyEnds): float
    {
        return $earlyEnds <= 0
            ? 0.0
            : $this->delays->delayFor($earlyEnds);
    }
}
