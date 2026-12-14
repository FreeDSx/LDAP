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

namespace FreeDSx\Ldap\Server\Metrics\Snapshot;

use FreeDSx\Ldap\Server\Metrics\Observation\MetricObservationInterface;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaSession;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaState;

use function is_string;

/**
 * The state of a replica's sync with its primary, which as an observation replaces the one recorded before it.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ReplicaMetrics implements MetricObservationInterface
{
    /**
     * @param int $lastSuccessAt Last time the sync made progress (Unix timestamp), or 0 when it never has.
     * @param int $lastFailureAt Last time the sync failed (Unix timestamp), or 0 when it never has.
     * @param int $consecutiveFailures Failures since the sync last made progress.
     */
    public function __construct(
        public ReplicaState $state,
        public int $lastSuccessAt = 0,
        public int $lastFailureAt = 0,
        public int $consecutiveFailures = 0,
        public ReplicaSession $session = ReplicaSession::Data,
    ) {}

    /**
     * The same sync once the process running it has gone, keeping when it last succeeded and failed.
     */
    public function stopped(): self
    {
        return new self(
            ReplicaState::Stopped,
            $this->lastSuccessAt,
            $this->lastFailureAt,
            $this->consecutiveFailures,
            $this->session,
        );
    }

    /**
     * @return array<string, int|string>
     */
    public function toArray(): array
    {
        return [
            'state' => $this->state->value,
            'last_success_at' => $this->lastSuccessAt,
            'last_failure_at' => $this->lastFailureAt,
            'consecutive_failures' => $this->consecutiveFailures,
            'session' => $this->session->value,
        ];
    }

    /**
     * Returns null when the data names no known state, as when no replica is configured.
     *
     * @param array<array-key, mixed> $data
     */
    public static function fromArray(array $data): ?self
    {
        $state = $data['state'] ?? null;
        $state = is_string($state)
            ? ReplicaState::tryFrom($state)
            : null;

        if ($state === null) {
            return null;
        }

        return new self(
            state: $state,
            lastSuccessAt: SnapshotValue::toInt($data['last_success_at'] ?? null),
            lastFailureAt: SnapshotValue::toInt($data['last_failure_at'] ?? null),
            consecutiveFailures: SnapshotValue::toInt($data['consecutive_failures'] ?? null),
            session: self::sessionOf($data['session'] ?? null),
        );
    }

    private static function sessionOf(mixed $session): ReplicaSession
    {
        $known = is_string($session)
            ? ReplicaSession::tryFrom($session)
            : null;

        return $known ?? ReplicaSession::Data;
    }
}
