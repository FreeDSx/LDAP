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

use FreeDSx\Ldap\Server\Metrics\Observation\ConnectionObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\JournalObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaSession;
use FreeDSx\Ldap\Server\Metrics\Snapshot\ConnectionMetrics;
use FreeDSx\Ldap\Server\Metrics\Snapshot\JournalMetrics;
use FreeDSx\Ldap\Server\Metrics\Snapshot\LifecycleMetrics;
use FreeDSx\Ldap\Server\Metrics\Snapshot\MetricsSnapshot;
use FreeDSx\Ldap\Server\Metrics\Snapshot\OperationMetrics;
use FreeDSx\Ldap\Server\Metrics\Snapshot\ReplicaMetrics;
use FreeDSx\Ldap\Server\Metrics\Snapshot\TaskMetrics;
use FreeDSx\Ldap\Server\Metrics\Snapshot\TrafficMetrics;
use FreeDSx\Ldap\Server\Metrics\Store\MetricsStoreInterface;

use function array_filter;
use function array_map;
use function array_sum;
use function array_values;
use function explode;
use function max;
use function str_starts_with;
use function strlen;
use function substr;

/**
 * Reads the stored metric values back into a snapshot.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class StoredMetricsReader
{
    public function snapshot(MetricsStoreInterface $store): MetricsSnapshot
    {
        $rows = $store->rows();

        return new MetricsSnapshot(
            lifecycle: $this->lifecycle($rows),
            connections: $this->connections($rows),
            operations: $this->operations($rows),
            operationsInProgress: $this->inProgress($rows),
            traffic: new TrafficMetrics(
                bytesSent: $rows[MetricKey::BYTES_SENT] ?? 0,
                bytesReceived: $rows[MetricKey::BYTES_RECEIVED] ?? 0,
                entriesReturned: $rows[MetricKey::ENTRIES_RETURNED] ?? 0,
            ),
            journal: new JournalMetrics(
                pruneSuccesses: $rows[MetricKey::journal(JournalObservation::PruneSucceeded)] ?? 0,
                pruneFailures: $rows[MetricKey::journal(JournalObservation::PruneFailed)] ?? 0,
            ),
            replica: $this->replica(
                $rows,
                ReplicaSession::Data,
            ),
            sharedSync: $this->replica(
                $rows,
                ReplicaSession::Shared,
            ),
            tasks: $this->tasks($rows),
        );
    }

    /**
     * The state of each sync that has reported.
     *
     * @param array<string, int> $rows
     * @return list<ReplicaMetrics>
     */
    public function replicas(array $rows): array
    {
        return array_values(array_filter(array_map(
            fn(ReplicaSession $session): ?ReplicaMetrics => $this->replica(
                $rows,
                $session,
            ),
            ReplicaSession::cases(),
        )));
    }

    /**
     * @param array<string, int> $rows
     */
    public function replica(
        array $rows,
        ReplicaSession $session,
    ): ?ReplicaMetrics {
        $state = MetricKey::replicaStateOf($rows[MetricKey::replicaState($session)] ?? 0);

        if ($state === null) {
            return null;
        }

        return new ReplicaMetrics(
            state: $state,
            lastSuccessAt: $rows[MetricKey::replicaLastSuccess($session)] ?? 0,
            lastFailureAt: $rows[MetricKey::replicaLastFailure($session)] ?? 0,
            consecutiveFailures: $rows[MetricKey::replicaFailures($session)] ?? 0,
            session: $session,
        );
    }

    /**
     * @param array<string, int> $rows
     * @return array<string, TaskMetrics>
     */
    private function tasks(array $rows): array
    {
        $tasks = [];
        $states = $this->group(
            $rows,
            MetricKey::TASK_STATES,
        );

        foreach ($states as $task => $code) {
            $state = MetricKey::taskStateOf($code);
            if ($state === null) {
                continue;
            }

            $tasks[$task] = new TaskMetrics(
                state: $state,
                failures: $rows[MetricKey::taskFailures($task)] ?? 0,
                restarts: $rows[MetricKey::taskRestarts($task)] ?? 0,
                lastFailureAt: $rows[MetricKey::taskLastFailure($task)] ?? 0,
            );
        }

        return $tasks;
    }

    /**
     * @param array<string, int> $rows
     */
    private function lifecycle(array $rows): LifecycleMetrics
    {
        return new LifecycleMetrics(
            startedAt: $rows[MetricKey::STARTED_AT] ?? 0,
            lastReloadAt: $rows[MetricKey::RELOADED_AT] ?? 0,
            // Every worker of a pool counts the same reloads, which makes the most any one has seen the pool's count.
            reloadCount: max([
                0,
                ...$this->group(
                    $rows,
                    MetricKey::RELOADS,
                ),
            ]),
            workers: array_sum($this->group(
                $rows,
                MetricKey::WORKERS,
            )),
        );
    }

    /**
     * @param array<string, int> $rows
     */
    private function connections(array $rows): ConnectionMetrics
    {
        $count = static fn(ConnectionObservation $observation): int => $rows[MetricKey::connections($observation)] ?? 0;

        return new ConnectionMetrics(
            active: $this->flooredSum($this->group(
                $rows,
                MetricKey::ACTIVE_CONNECTIONS,
            )),
            total: $count(ConnectionObservation::Opened),
            rejected: $count(ConnectionObservation::Rejected),
            writeTimeouts: $count(ConnectionObservation::WriteTimeout),
            idleTimeouts: $count(ConnectionObservation::IdleTimeout),
            readTimeouts: $count(ConnectionObservation::ReadTimeout),
            requestSizeExceeded: $count(ConnectionObservation::RequestSizeExceeded),
            protocolErrors: $count(ConnectionObservation::ProtocolError),
            unavailable: $count(ConnectionObservation::Unavailable),
        );
    }

    /**
     * @param array<string, int> $rows
     */
    private function operations(array $rows): OperationMetrics
    {
        $resultCodes = [];
        $codes = $this->group(
            $rows,
            MetricKey::RESULT_CODES,
        );
        foreach ($codes as $code => $count) {
            $resultCodes[(int) $code] = $count;
        }

        return new OperationMetrics(
            counts: $this->group(
                $rows,
                MetricKey::OPERATIONS,
            ),
            errors: $this->group(
                $rows,
                MetricKey::OPERATION_ERRORS,
            ),
            durationSeconds: array_map(
                static fn(int $micros): float => $micros / MetricKey::MICROSECONDS_PER_SECOND,
                $this->group(
                    $rows,
                    MetricKey::OPERATION_MICROS,
                ),
            ),
            resultCodeCounts: $resultCodes,
            bindCounts: $this->group(
                $rows,
                MetricKey::BIND_METHODS,
            ),
            searchScopeCounts: $this->group(
                $rows,
                MetricKey::SEARCH_SCOPES,
            ),
        );
    }

    /**
     * @param array<string, int> $rows
     * @return array<string, int>
     */
    private function inProgress(array $rows): array
    {
        $inProgress = [];
        $scopedCounts = $this->group(
            $rows,
            MetricKey::IN_PROGRESS,
        );

        foreach ($scopedCounts as $scoped => $count) {
            // Each worker keeps its own row per operation, floored on its own, and the pool total is their sum.
            $operation = explode(
                '.',
                $scoped,
                2,
            )[1] ?? $scoped;
            $inProgress[$operation] = ($inProgress[$operation] ?? 0) + max(
                0,
                $count,
            );
        }

        // A row lingers at zero once its operation has been seen, which would report idle types as in flight.
        return array_filter($inProgress);
    }

    /**
     * @param array<array-key, int> $values
     */
    private function flooredSum(array $values): int
    {
        return array_sum(array_map(
            static fn(int $value): int => max(
                0,
                $value,
            ),
            $values,
        ));
    }

    /**
     * The values whose keys start with a prefix, keyed by what follows it.
     *
     * @param array<string, int> $rows
     * @return array<string, int>
     */
    private function group(
        array $rows,
        string $prefix,
    ): array {
        $group = [];

        foreach ($rows as $key => $value) {
            if (!str_starts_with($key, $prefix)) {
                continue;
            }

            $name = substr(
                $key,
                strlen($prefix),
            );
            $group[$name] = $value;
        }

        return $group;
    }
}
