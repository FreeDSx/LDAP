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

use FreeDSx\Ldap\Server\Metrics\Snapshot\ConnectionCloseMetrics;
use FreeDSx\Ldap\Server\Metrics\Snapshot\JournalMetrics;
use FreeDSx\Ldap\Server\Metrics\Snapshot\OperationMetrics;
use FreeDSx\Ldap\Server\Metrics\Snapshot\ReplicaMetrics;
use FreeDSx\Ldap\Server\Metrics\Snapshot\TrafficMetrics;

/**
 * The additive metrics a child process reports to the parent in one rollup flush.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class MetricsDelta
{
    /**
     * @param ?ReplicaMetrics $replica The replica's state when it changed since the last delta, replacing the parent's.
     */
    public function __construct(
        public OperationMetrics $operations = new OperationMetrics(),
        public TrafficMetrics $traffic = new TrafficMetrics(),
        public JournalMetrics $journal = new JournalMetrics(),
        public ?ReplicaMetrics $replica = null,
        public ConnectionCloseMetrics $closes = new ConnectionCloseMetrics(),
    ) {}
}
