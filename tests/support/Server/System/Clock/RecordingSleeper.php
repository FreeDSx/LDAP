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

use FreeDSx\Ldap\Server\System\Clock\Sleeper\YieldingSleeperInterface;

/**
 * Test sleeper that records every requested duration and yield instead of pausing.
 */
final class RecordingSleeper implements YieldingSleeperInterface
{
    /**
     * @var list<float>
     */
    public array $durations = [];

    public int $yields = 0;

    public function sleep(float $seconds): void
    {
        $this->durations[] = $seconds;
    }

    public function yield(): void
    {
        $this->yields++;
    }
}
