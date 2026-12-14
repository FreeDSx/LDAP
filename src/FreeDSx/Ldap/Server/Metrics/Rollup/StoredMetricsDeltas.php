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

use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Recorder\MetricKey;
use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsReader;
use FreeDSx\Ldap\Server\Metrics\Store\MetricsStoreInterface;

use function array_filter;
use function array_keys;

use const ARRAY_FILTER_USE_KEY;

/**
 * Moves the counters a forked child records into the parent's store, for a runner whose children keep their own.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class StoredMetricsDeltas
{
    public function __construct(
        private readonly MetricsStoreInterface $store,
        private readonly MetricsRecorderInterface $recorder,
        private readonly StoredMetricsReader $reader = new StoredMetricsReader(),
    ) {}

    /**
     * Returns what was counted since the last delta and clears it.
     */
    public function take(): MetricsDelta
    {
        $rows = $this->store->rows();
        $delta = new MetricsDelta(
            array_filter(
                $rows,
                MetricKey::isCounter(...),
                ARRAY_FILTER_USE_KEY,
            ),
            $this->reader->replicas($rows),
        );

        $this->reset();

        return $delta;
    }

    /**
     * Clears the counters and replica state a child inherited from the parent, leaving it to report only its own.
     */
    public function reset(): void
    {
        foreach (array_keys($this->store->rows()) as $key) {
            if (!MetricKey::isCounter($key) && !MetricKey::isReplica($key)) {
                continue;
            }

            $this->store->remove($key);
        }
    }

    public function merge(MetricsDelta $delta): void
    {
        foreach ($delta->counters as $key => $amount) {
            $this->store->add(
                $key,
                $amount,
            );
        }

        foreach ($delta->replicas as $replica) {
            $this->recorder->record($replica);
        }
    }
}
