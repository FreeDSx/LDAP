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

namespace Tests\Support\FreeDSx\Ldap\Server\System\Clock;

use FreeDSx\Ldap\Server\System\Clock\Sleeper\StoppableSleeperInterface;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;

use function round;
use function sprintf;

/**
 * Test sleeper that moves a frozen clock on by each requested duration and records it, until it is stopped.
 */
final class ClockAdvancingSleeper implements StoppableSleeperInterface
{
    /**
     * @var list<float>
     */
    public array $durations = [];

    private bool $isStopped = false;

    public function __construct(private readonly FrozenClock $clock) {}

    public function sleep(float $seconds): void
    {
        if ($this->isStopped) {
            return;
        }

        $this->durations[] = $seconds;
        $this->clock->setTo($this->clock->now()->modify(sprintf(
            '+%d microseconds',
            (int) round($seconds * 1_000_000),
        )));
    }

    public function stop(): void
    {
        $this->isStopped = true;
    }
}
