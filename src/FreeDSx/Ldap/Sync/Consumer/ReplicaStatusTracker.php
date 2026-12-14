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

namespace FreeDSx\Ldap\Sync\Consumer;

use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaSession;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaState;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsFlushInterface;
use FreeDSx\Ldap\Server\Metrics\Snapshot\ReplicaMetrics;

/**
 * Keeps the server metrics in step with where the replica's sync stands.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ReplicaStatusTracker
{
    private ReplicaState $state = ReplicaState::Connecting;

    private int $lastSuccessAt = 0;

    private int $lastFailureAt = 0;

    private int $consecutiveFailures = 0;

    private ?ReplicaMetrics $recorded = null;

    public function __construct(
        private readonly MetricsRecorderInterface $recorder,
        private readonly MetricsFlushInterface $flush,
        private readonly ClockInterface $clock,
        private readonly ReplicaSession $session = ReplicaSession::Data,
    ) {}

    public function connecting(): void
    {
        $this->moveTo(ReplicaState::Connecting);
    }

    public function refreshing(): void
    {
        $this->moveTo(ReplicaState::Refreshing);
    }

    /**
     * The sync made progress, which puts its failures behind it.
     */
    public function succeeded(): void
    {
        $this->lastSuccessAt = $this->now();
        $this->consecutiveFailures = 0;
        $this->moveTo(ReplicaState::Persisting);
    }

    /**
     * @return int The failures since the sync last made progress, this one included.
     */
    public function failed(): int
    {
        $this->lastFailureAt = $this->now();
        $this->consecutiveFailures++;
        $this->moveTo(ReplicaState::Retrying);

        return $this->consecutiveFailures;
    }

    public function stopped(): void
    {
        $this->moveTo(ReplicaState::Stopped);
    }

    public function state(): ReplicaState
    {
        return $this->state;
    }

    /**
     * Records only a change, so a busy persist stage sends at most one update a second.
     */
    private function moveTo(ReplicaState $state): void
    {
        $this->state = $state;
        $metrics = new ReplicaMetrics(
            $state,
            $this->lastSuccessAt,
            $this->lastFailureAt,
            $this->consecutiveFailures,
            $this->session,
        );

        if ($metrics->toArray() === $this->recorded?->toArray()) {
            return;
        }

        $this->recorded = $metrics;
        $this->recorder->record($metrics);
        $this->flush->flushNow();
    }

    private function now(): int
    {
        return $this->clock->now()->getTimestamp();
    }
}
