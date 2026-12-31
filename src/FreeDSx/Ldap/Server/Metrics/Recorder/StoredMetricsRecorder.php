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

namespace FreeDSx\Ldap\Server\Metrics\Recorder;

use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\MetricsSnapshotProvider;
use FreeDSx\Ldap\Server\Metrics\Observation\ConnectionObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\JournalObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\MetricObservationInterface;
use FreeDSx\Ldap\Server\Metrics\Observation\OperationObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\OperationStartedObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaSession;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaState;
use FreeDSx\Ldap\Server\Metrics\Observation\ServerObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\ServerTransition;
use FreeDSx\Ldap\Server\Metrics\Observation\TaskObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\TaskState;
use FreeDSx\Ldap\Server\Metrics\Observation\TrafficObservation;
use FreeDSx\Ldap\Server\Metrics\Snapshot\MetricsSnapshot;
use FreeDSx\Ldap\Server\Metrics\Snapshot\ReplicaMetrics;
use FreeDSx\Ldap\Server\Metrics\Store\ArrayMetricsStore;
use FreeDSx\Ldap\Server\Metrics\Store\MetricsStoreInterface;

use function array_keys;
use function max;
use function round;
use function str_starts_with;
use function strlen;
use function substr;

/**
 * Records every metric into a store of named values and reads them back as a snapshot.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class StoredMetricsRecorder implements MetricsRecorderInterface, MetricsSnapshotProvider
{
    private int $workerId = 0;

    public function __construct(
        private readonly MetricsStoreInterface $store = new ArrayMetricsStore(),
        private readonly StoredMetricsReader $reader = new StoredMetricsReader(),
    ) {}

    public function record(MetricObservationInterface $observation): void
    {
        match (true) {
            $observation instanceof OperationStartedObservation => $this->store->add(
                MetricKey::inProgress(
                    $this->workerId,
                    $observation->operation,
                ),
                1,
            ),
            $observation instanceof OperationObservation => $this->operationObserved($observation),
            $observation instanceof TrafficObservation => $this->trafficObserved($observation),
            $observation instanceof ConnectionObservation => $this->connectionObserved($observation),
            $observation instanceof JournalObservation => $this->store->add(
                MetricKey::journal($observation),
                1,
            ),
            $observation instanceof ReplicaMetrics => $this->replicaObserved($observation),
            $observation instanceof ServerObservation => $this->serverObserved($observation),
            $observation instanceof TaskObservation => $this->taskObserved($observation),
            default => null,
        };
    }

    public function snapshot(): MetricsSnapshot
    {
        return $this->reader->snapshot($this->store);
    }

    /**
     * Claims a pool worker's gauges, discarding what an earlier process under the same id left behind.
     */
    public function beginWorker(int $workerId): void
    {
        $this->claimProcess($workerId);

        // Reporting for duty is what makes the worker count an observation rather than a prediction.
        $this->store->set(
            MetricKey::worker($workerId),
            1,
        );
    }

    /**
     * Claims the pool process that runs the background tasks, which serves no clients and is not counted as a worker.
     */
    public function beginTaskProcess(int $processId): void
    {
        $this->claimProcess($processId);
    }

    /**
     * Discards the gauges of a process that has ended, and marks its syncs and tasks as stopped.
     */
    public function endProcess(int $processId): void
    {
        foreach (array_keys($this->store->rows()) as $key) {
            if (!MetricKey::isGaugeOf($key, $processId)) {
                continue;
            }

            $this->store->remove($key);
        }

        $this->stopReplicasOf($processId);
        $this->stopTasksOf($processId);
    }

    /**
     * Records under the process id from here on, and discards what an earlier process under it left behind.
     */
    private function claimProcess(int $processId): void
    {
        $this->workerId = $processId;
        $this->endProcess($processId);
    }

    private function operationObserved(OperationObservation $observation): void
    {
        $operation = $observation->operation;
        $micros = (int) round($observation->durationSeconds * MetricKey::MICROSECONDS_PER_SECOND);
        $amounts = [
            MetricKey::inProgress(
                $this->workerId,
                $operation,
            ) => -1,
            MetricKey::operations($operation) => 1,
            MetricKey::operationMicros($operation) => $micros,
        ];

        if ($observation->resultCode !== null) {
            $amounts[MetricKey::resultCode($observation->resultCode)] = 1;
        }

        if (!$observation->succeeded) {
            $amounts[MetricKey::operationErrors($operation)] = 1;
        }

        if ($observation->bindMethod !== null) {
            $amounts[MetricKey::bindMethod($observation->bindMethod)] = 1;
        }

        if ($observation->searchScope !== null) {
            $amounts[MetricKey::searchScope($observation->searchScope)] = 1;
        }

        foreach ($amounts as $key => $amount) {
            $this->store->add(
                $key,
                $amount,
            );
        }
    }

    private function trafficObserved(TrafficObservation $observation): void
    {
        $this->store->add(
            MetricKey::BYTES_SENT,
            $observation->bytesSent,
        );
        $this->store->add(
            MetricKey::BYTES_RECEIVED,
            $observation->bytesReceived,
        );
        $this->store->add(
            MetricKey::ENTRIES_RETURNED,
            $observation->entriesReturned,
        );
    }

    private function connectionObserved(ConnectionObservation $observation): void
    {
        if ($observation === ConnectionObservation::Closed) {
            $this->store->add(
                MetricKey::activeConnections($this->workerId),
                -1,
            );

            return;
        }

        if ($observation === ConnectionObservation::Opened) {
            $this->store->add(
                MetricKey::activeConnections($this->workerId),
                1,
            );
        }

        $this->store->add(
            MetricKey::connections($observation),
            1,
        );
    }

    /**
     * The times keep the later value, which stops a restarted worker erasing what its predecessor recorded.
     */
    private function replicaObserved(ReplicaMetrics $replica): void
    {
        $session = $replica->session;
        $this->setLater(
            MetricKey::replicaLastSuccess($session),
            $replica->lastSuccessAt,
        );
        $this->setLater(
            MetricKey::replicaLastFailure($session),
            $replica->lastFailureAt,
        );
        $this->store->set(
            MetricKey::replicaFailures($session),
            $replica->consecutiveFailures,
        );
        $this->store->set(
            MetricKey::replicaWorker($session),
            $this->workerId,
        );

        // Written last, since the state is what puts the other values in a snapshot.
        $this->store->set(
            MetricKey::replicaState($session),
            MetricKey::stateCode($replica->state),
        );
    }

    private function serverObserved(ServerObservation $observation): void
    {
        match ($observation->transition) {
            ServerTransition::Started => $this->serverStarted($observation->at),
            ServerTransition::Reloaded => $this->serverReloaded($observation->at),
        };
    }

    /**
     * Every worker reports the same start, which the first to record it keeps.
     */
    private function serverStarted(int $startedAt): void
    {
        if ($this->store->get(MetricKey::STARTED_AT) !== 0) {
            return;
        }

        $this->store->set(
            MetricKey::STARTED_AT,
            $startedAt,
        );
    }

    private function serverReloaded(int $reloadedAt): void
    {
        $this->store->set(
            MetricKey::RELOADED_AT,
            $reloadedAt,
        );
        $this->store->add(
            MetricKey::reloads($this->workerId),
            1,
        );
    }

    /**
     * Each sync the worker ran reads as stopped until a restarted worker resumes it.
     */
    private function stopReplicasOf(int $workerId): void
    {
        foreach (ReplicaSession::cases() as $session) {
            if (!$this->isSyncedBy($session, $workerId)) {
                continue;
            }

            $this->store->set(
                MetricKey::replicaState($session),
                MetricKey::stateCode(ReplicaState::Stopped),
            );
        }
    }

    private function isSyncedBy(
        ReplicaSession $session,
        int $workerId,
    ): bool {
        return $this->store->get(MetricKey::replicaState($session)) !== 0
            && $this->store->get(MetricKey::replicaWorker($session)) === $workerId;
    }

    private function taskObserved(TaskObservation $observation): void
    {
        $task = $observation->task;

        if ($observation->state === TaskState::Failed) {
            $this->store->add(
                MetricKey::taskFailures($task),
                1,
            );
            $this->setLater(
                MetricKey::taskLastFailure($task),
                $observation->at,
            );
        }
        if ($observation->isRestart) {
            $this->store->add(
                MetricKey::taskRestarts($task),
                1,
            );
        }

        $this->store->set(
            MetricKey::taskWorker($task),
            $this->workerId,
        );
        $this->store->set(
            MetricKey::taskState($task),
            MetricKey::stateCode($observation->state),
        );
    }

    /**
     * The tasks read as stopped until a restarted worker starts its predecessor's tasks again.
     */
    private function stopTasksOf(int $workerId): void
    {
        $rows = $this->store->rows();

        foreach (array_keys($rows) as $key) {
            if (!str_starts_with($key, MetricKey::TASK_STATES)) {
                continue;
            }

            $task = substr(
                $key,
                strlen(MetricKey::TASK_STATES),
            );
            if (($rows[MetricKey::taskWorker($task)] ?? 0) !== $workerId) {
                continue;
            }

            $this->store->set(
                $key,
                MetricKey::stateCode(TaskState::Stopped),
            );
        }
    }

    private function setLater(
        string $key,
        int $value,
    ): void {
        $this->store->set(
            $key,
            max(
                $this->store->get($key),
                $value,
            ),
        );
    }
}
