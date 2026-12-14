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

namespace FreeDSx\Ldap\Server\Metrics\Rollup;

use FreeDSx\Ldap\Server\Metrics\Snapshot\ReplicaMetrics;

/**
 * The additive metrics a child process reports to the parent in one rollup flush.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class MetricsDelta
{
    /**
     * @param array<string, int> $counters What each counter grew by since the last delta, keyed by its stored name.
     * @param ?ReplicaMetrics $replica Replica state changed since the last delta, merged keeping the later times.
     */
    public function __construct(
        public array $counters = [],
        public ?ReplicaMetrics $replica = null,
    ) {}
}
