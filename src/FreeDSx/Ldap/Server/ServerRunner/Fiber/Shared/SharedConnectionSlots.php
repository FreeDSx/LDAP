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

use FreeDSx\Ldap\Server\ServerRunner\ConnectionSlotsInterface;

/**
 * Connection slots counted across the workers of a pool.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SharedConnectionSlots implements ConnectionSlotsInterface
{
    private int $held = 0;

    public function __construct(private readonly ProcessCounters $counters) {}

    /**
     * Adds first and backs out when over since another worker may take the last slot meanwhile.
     */
    public function tryAcquire(int $maxConnections): bool
    {
        $this->hold($this->held + 1);

        if ($maxConnections <= 0 || $this->counters->total(Counter::HeldConnections) <= $maxConnections) {
            return true;
        }
        $this->release();

        return false;
    }

    public function release(): void
    {
        $this->hold($this->held - 1);
    }

    private function hold(int $connections): void
    {
        $this->held = $connections;
        $this->counters->set(
            Counter::HeldConnections,
            $connections,
        );
    }
}
