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

use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\Metrics\Observation\ConnectionObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\JournalObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaSession;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaState;
use FreeDSx\Ldap\Server\Metrics\Observation\TaskState;

use function array_search;
use function str_starts_with;

/**
 * Names the stored values each metric is recorded under.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class MetricKey
{
    /**
     * Durations are summed as whole microseconds, since a stored value cannot hold a float.
     */
    public const MICROSECONDS_PER_SECOND = 1_000_000.0;

    public const STARTED_AT = self::STATE . 'startedAt';

    public const RELOADED_AT = self::STATE . 'reloadedAt';

    public const RELOADS = self::STATE . 'reloads.';

    public const REPLICA = self::STATE . 'replica.';

    /**
     * Each long-lived task's state, as its position among the cases plus one.
     */
    public const TASK_STATES = self::TASK . 'state.';

    /**
     * The worker that recorded each long-lived task's state.
     */
    public const TASK_WORKERS = self::TASK . 'worker.';

    public const TASK_LAST_FAILURES = self::TASK . 'lastFailureAt.';

    public const TASK_FAILURES = 'task.failures.';

    public const TASK_RESTARTS = 'task.restarts.';

    public const WORKERS = self::GAUGE . 'worker.';

    public const ACTIVE_CONNECTIONS = self::GAUGE . 'conn.';

    public const IN_PROGRESS = self::GAUGE . 'op.';

    public const OPERATIONS = 'op.n.';

    public const OPERATION_ERRORS = 'op.err.';

    public const OPERATION_MICROS = 'op.us.';

    public const RESULT_CODES = 'rc.';

    public const BIND_METHODS = 'bind.';

    public const SEARCH_SCOPES = 'scope.';

    public const BYTES_SENT = 'traffic.sent';

    public const BYTES_RECEIVED = 'traffic.received';

    public const ENTRIES_RETURNED = 'traffic.entries';

    /**
     * Values describing the server rather than counting events, which a child never sends on to the parent.
     */
    private const STATE = 'state.';

    /**
     * Values a single worker owns, which a snapshot sums across the workers.
     */
    private const GAUGE = 'gauge.';

    private const TASK = self::STATE . 'task.';

    private const CONNECTIONS = 'conn.';

    private const JOURNAL = 'journal.';

    public static function operations(OperationType $operation): string
    {
        return self::OPERATIONS . $operation->value;
    }

    public static function operationErrors(OperationType $operation): string
    {
        return self::OPERATION_ERRORS . $operation->value;
    }

    public static function operationMicros(OperationType $operation): string
    {
        return self::OPERATION_MICROS . $operation->value;
    }

    public static function resultCode(int $resultCode): string
    {
        return self::RESULT_CODES . $resultCode;
    }

    public static function bindMethod(string $bindMethod): string
    {
        return self::BIND_METHODS . $bindMethod;
    }

    public static function searchScope(string $searchScope): string
    {
        return self::SEARCH_SCOPES . $searchScope;
    }

    public static function connections(ConnectionObservation $observation): string
    {
        return self::CONNECTIONS . $observation->value;
    }

    public static function journal(JournalObservation $observation): string
    {
        return self::JOURNAL . $observation->value;
    }

    /**
     * The state's position among the cases plus one, as 0 means the sync has not reported.
     */
    public static function replicaState(ReplicaSession $session): string
    {
        return self::replica($session) . 'state';
    }

    public static function replicaLastSuccess(ReplicaSession $session): string
    {
        return self::replica($session) . 'lastSuccessAt';
    }

    public static function replicaLastFailure(ReplicaSession $session): string
    {
        return self::replica($session) . 'lastFailureAt';
    }

    public static function replicaFailures(ReplicaSession $session): string
    {
        return self::replica($session) . 'consecutiveFailures';
    }

    /**
     * The worker whose sync recorded the state.
     */
    public static function replicaWorker(ReplicaSession $session): string
    {
        return self::replica($session) . 'worker';
    }

    public static function reloads(int $workerId): string
    {
        return self::RELOADS . $workerId;
    }

    public static function worker(int $workerId): string
    {
        return self::WORKERS . $workerId;
    }

    public static function activeConnections(int $workerId): string
    {
        return self::ACTIVE_CONNECTIONS . $workerId;
    }

    /**
     * The worker comes ahead of the operation, which lets a restarted worker find its own rows.
     */
    public static function inProgress(
        int $workerId,
        OperationType $operation,
    ): string {
        return self::IN_PROGRESS . $workerId . '.' . $operation->value;
    }

    public static function taskState(string $task): string
    {
        return self::TASK_STATES . $task;
    }

    public static function taskWorker(string $task): string
    {
        return self::TASK_WORKERS . $task;
    }

    public static function taskLastFailure(string $task): string
    {
        return self::TASK_LAST_FAILURES . $task;
    }

    public static function taskFailures(string $task): string
    {
        return self::TASK_FAILURES . $task;
    }

    public static function taskRestarts(string $task): string
    {
        return self::TASK_RESTARTS . $task;
    }

    /**
     * Whether a value only ever grows, which is what a child sends on to the parent.
     */
    public static function isCounter(string $key): bool
    {
        return !str_starts_with(
            $key,
            self::STATE,
        ) && !str_starts_with(
            $key,
            self::GAUGE,
        );
    }

    public static function isReplica(string $key): bool
    {
        return str_starts_with(
            $key,
            self::REPLICA,
        );
    }

    /**
     * Whether a value is one of the gauges the given worker owns.
     */
    public static function isGaugeOf(
        string $key,
        int $workerId,
    ): bool {
        if ($key === self::activeConnections($workerId)) {
            return true;
        }

        return str_starts_with(
            $key,
            self::IN_PROGRESS . $workerId . '.',
        );
    }

    public static function stateCode(ReplicaState|TaskState $state): int
    {
        $position = array_search(
            $state,
            $state::cases(),
            true,
        );

        return $position === false
            ? 0
            : $position + 1;
    }

    public static function replicaStateOf(int $code): ?ReplicaState
    {
        return ReplicaState::cases()[$code - 1] ?? null;
    }

    public static function taskStateOf(int $code): ?TaskState
    {
        return TaskState::cases()[$code - 1] ?? null;
    }

    private static function replica(ReplicaSession $session): string
    {
        return self::REPLICA . $session->value . '.';
    }
}
