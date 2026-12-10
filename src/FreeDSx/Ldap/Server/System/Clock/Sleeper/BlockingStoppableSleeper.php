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

namespace FreeDSx\Ldap\Server\System\Clock\Sleeper;

use function min;

/**
 * Blocks for the duration in short slices, checking for a stop before each one.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class BlockingStoppableSleeper implements StoppableSleeperInterface
{
    /**
     * A stop that a signal handler runs just before a slice starts still ends the sleep within one slice.
     */
    private const SLICE_SECONDS = 0.25;

    private bool $isStopped = false;

    public function __construct(private readonly SleeperInterface $sleeper = new BlockingSleeper()) {}

    public function sleep(float $seconds): void
    {
        $remaining = $seconds;

        while (!$this->isStopped && $remaining > 0.0) {
            $slice = min(
                $remaining,
                self::SLICE_SECONDS,
            );
            $this->sleeper->sleep($slice);
            $remaining -= $slice;
        }
    }

    public function stop(): void
    {
        $this->isStopped = true;
    }
}
