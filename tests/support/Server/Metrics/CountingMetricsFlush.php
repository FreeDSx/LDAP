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

namespace Tests\Support\FreeDSx\Ldap\Server\Metrics;

use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsFlushInterface;

/**
 * Counts the flushes asked of it, so a test can tell when recorded metrics were sent on.
 */
final class CountingMetricsFlush implements MetricsFlushInterface
{
    private int $flushes = 0;

    public function flushNow(): void
    {
        $this->flushes++;
    }

    public function flushes(): int
    {
        return $this->flushes;
    }
}
