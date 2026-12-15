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

namespace Tests\Unit\FreeDSx\Ldap\Server\Metrics\Recorder;

use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Metrics\Observation\ConnectionObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\JournalObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\OperationObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\OperationStartedObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaSession;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaState;
use FreeDSx\Ldap\Server\Metrics\Observation\ServerObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\ServerTransition;
use FreeDSx\Ldap\Server\Metrics\Observation\TaskObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\TaskState;
use FreeDSx\Ldap\Server\Metrics\Observation\TrafficObservation;
use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Snapshot\JournalMetrics;
use FreeDSx\Ldap\Server\Metrics\Snapshot\MetricsSnapshot;
use FreeDSx\Ldap\Server\Metrics\Snapshot\ReplicaMetrics;
use FreeDSx\Ldap\Server\Metrics\Snapshot\TaskMetrics;
use FreeDSx\Ldap\Server\Metrics\Store\ArrayMetricsStore;
use FreeDSx\Ldap\Server\Metrics\Store\MetricsStoreInterface;
use FreeDSx\Ldap\Server\Metrics\Store\SwooleTableMetricsStore;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\Metrics\UntrackedObservation;

final class StoredMetricsRecorderTest extends TestCase
{
    use RequiresExtensionsTrait;

    private StoredMetricsRecorder $subject;

    protected function setUp(): void
    {
        $this->subject = new StoredMetricsRecorder();
    }

    public function test_it_starts_empty(): void
    {
        self::assertEquals(
            new MetricsSnapshot(),
            $this->subject->snapshot(),
        );
    }

    public function test_it_ignores_an_observation_it_does_not_track(): void
    {
        $this->subject->record(new UntrackedObservation());

        self::assertEquals(
            new MetricsSnapshot(),
            $this->subject->snapshot(),
        );
    }

    public function test_it_records_operations_with_counts_errors_and_durations(): void
    {
        $this->observe(
            OperationType::Search,
            durationSeconds: 0.5,
        );
        $this->observe(
            OperationType::Search,
            succeeded: false,
            durationSeconds: 0.25,
            resultCode: ResultCode::NO_SUCH_OBJECT,
        );
        $this->observe(OperationType::Bind);

        $operations = $this->subject->snapshot()->operations;

        self::assertSame(
            ['search' => 2, 'bind' => 1],
            $operations->counts,
        );
        self::assertSame(
            ['search' => 1],
            $operations->errors,
        );
        self::assertSame(
            0.75,
            $operations->durationSeconds['search'],
        );
        self::assertSame(
            [
                ResultCode::SUCCESS => 2,
                ResultCode::NO_SUCH_OBJECT => 1,
            ],
            $operations->resultCodeCounts,
        );
    }

    public function test_it_reports_a_duration_of_whole_seconds_as_a_float(): void
    {
        $this->observe(
            OperationType::Search,
            durationSeconds: 1.0,
        );

        self::assertSame(
            ['search' => 1.0],
            $this->subject->snapshot()->operations->durationSeconds,
        );
    }

    public function test_it_rounds_each_duration_to_the_nearest_microsecond(): void
    {
        $this->observe(
            OperationType::Search,
            durationSeconds: 0.0000016,
        );
        $this->observe(
            OperationType::Search,
            durationSeconds: 0.0000016,
        );

        self::assertSame(
            ['search' => 0.000004],
            $this->subject->snapshot()->operations->durationSeconds,
        );
    }

    public function test_it_records_bind_method_and_search_scope_breakdowns(): void
    {
        $this->observe(
            OperationType::Bind,
            bindMethod: 'anonymous',
        );
        $this->observe(
            OperationType::Bind,
            bindMethod: 'simple',
        );
        $this->observe(
            OperationType::Search,
            searchScope: 'sub',
        );

        $operations = $this->subject->snapshot()->operations;

        self::assertSame(
            ['anonymous' => 1, 'simple' => 1],
            $operations->bindCounts,
        );
        self::assertSame(
            ['sub' => 1],
            $operations->searchScopeCounts,
        );
    }

    public function test_an_operation_in_flight_is_counted_until_it_completes(): void
    {
        $this->subject->record(new OperationStartedObservation(OperationType::Search));
        $this->subject->record(new OperationStartedObservation(OperationType::Search));
        $this->subject->record(new OperationStartedObservation(OperationType::Bind));

        self::assertSame(
            ['search' => 2, 'bind' => 1],
            $this->subject->snapshot()->operationsInProgress,
        );

        $this->observe(OperationType::Search);
        $this->observe(OperationType::Search);

        self::assertSame(
            ['bind' => 1],
            $this->subject->snapshot()->operationsInProgress,
        );
    }

    public function test_an_unmatched_completion_does_not_report_a_negative_gauge(): void
    {
        $this->observe(OperationType::Search);

        self::assertSame(
            [],
            $this->subject->snapshot()->operationsInProgress,
        );
    }

    public function test_the_active_connection_gauge_rises_on_open_and_falls_on_close(): void
    {
        $this->subject->record(ConnectionObservation::Opened);
        $this->subject->record(ConnectionObservation::Opened);
        $this->subject->record(ConnectionObservation::Closed);

        $connections = $this->subject->snapshot()->connections;

        self::assertSame(
            1,
            $connections->active,
        );
        self::assertSame(
            2,
            $connections->total,
        );
    }

    public function test_closing_more_than_were_opened_floors_the_gauge_at_zero(): void
    {
        $this->subject->record(ConnectionObservation::Closed);

        self::assertSame(
            0,
            $this->subject->snapshot()->connections->active,
        );
    }

    public function test_it_counts_rejected_connections_and_each_close_reason(): void
    {
        $this->subject->record(ConnectionObservation::Rejected);
        $this->subject->record(ConnectionObservation::WriteTimeout);
        $this->subject->record(ConnectionObservation::WriteTimeout);
        $this->subject->record(ConnectionObservation::IdleTimeout);
        $this->subject->record(ConnectionObservation::ReadTimeout);
        $this->subject->record(ConnectionObservation::ReadTimeout);
        $this->subject->record(ConnectionObservation::ReadTimeout);
        $this->subject->record(ConnectionObservation::RequestSizeExceeded);
        $this->subject->record(ConnectionObservation::ProtocolError);
        $this->subject->record(ConnectionObservation::Unavailable);

        $connections = $this->subject->snapshot()->connections;

        self::assertSame(
            [1, 2, 1, 3, 1, 1, 1],
            [
                $connections->rejected,
                $connections->writeTimeouts,
                $connections->idleTimeouts,
                $connections->readTimeouts,
                $connections->requestSizeExceeded,
                $connections->protocolErrors,
                $connections->unavailable,
            ],
        );
    }

    public function test_it_accumulates_traffic(): void
    {
        $this->subject->record(new TrafficObservation(
            bytesSent: 100,
            bytesReceived: 50,
            entriesReturned: 3,
        ));
        $this->subject->record(new TrafficObservation(
            bytesSent: 20,
            bytesReceived: 10,
            entriesReturned: 1,
        ));

        $traffic = $this->subject->snapshot()->traffic;

        self::assertSame(
            [120, 60, 4],
            [
                $traffic->bytesSent,
                $traffic->bytesReceived,
                $traffic->entriesReturned,
            ],
        );
    }

    public function test_it_counts_journal_prunes(): void
    {
        $this->subject->record(JournalObservation::PruneSucceeded);
        $this->subject->record(JournalObservation::PruneSucceeded);
        $this->subject->record(JournalObservation::PruneFailed);

        self::assertEquals(
            new JournalMetrics(
                pruneSuccesses: 2,
                pruneFailures: 1,
            ),
            $this->subject->snapshot()->journal,
        );
    }

    public function test_the_first_start_time_recorded_is_kept(): void
    {
        $this->subject->record(new ServerObservation(
            ServerTransition::Started,
            1_000,
        ));
        $this->subject->record(new ServerObservation(
            ServerTransition::Started,
            2_000,
        ));

        self::assertSame(
            1_000,
            $this->subject->snapshot()->lifecycle->startedAt,
        );
    }

    public function test_reloads_are_counted_and_the_latest_time_kept(): void
    {
        $this->subject->record(new ServerObservation(
            ServerTransition::Reloaded,
            2_000,
        ));
        $this->subject->record(new ServerObservation(
            ServerTransition::Reloaded,
            3_000,
        ));

        $lifecycle = $this->subject->snapshot()->lifecycle;

        self::assertSame(
            2,
            $lifecycle->reloadCount,
        );
        self::assertSame(
            3_000,
            $lifecycle->lastReloadAt,
        );
    }

    public function test_it_reports_no_replica_until_one_records_its_state(): void
    {
        self::assertNull($this->subject->snapshot()->replica);
    }

    #[DataProvider('replicaStates')]
    public function test_it_reports_the_latest_replica_state(ReplicaState $state): void
    {
        $this->subject->record(new ReplicaMetrics(ReplicaState::Connecting));
        $this->subject->record(new ReplicaMetrics(
            $state,
            1_000,
            2_000,
            3,
        ));

        self::assertEquals(
            new ReplicaMetrics(
                $state,
                1_000,
                2_000,
                3,
            ),
            $this->subject->snapshot()->replica,
        );
    }

    public function test_it_reports_the_shared_configuration_sync_apart_from_the_data_sync(): void
    {
        $this->subject->record(new ReplicaMetrics(
            ReplicaState::Persisting,
            1_000,
        ));
        $this->subject->record(new ReplicaMetrics(
            ReplicaState::Retrying,
            lastFailureAt: 2_000,
            consecutiveFailures: 4,
            session: ReplicaSession::Shared,
        ));

        $snapshot = $this->subject->snapshot();

        self::assertEquals(
            [
                new ReplicaMetrics(
                    ReplicaState::Persisting,
                    1_000,
                ),
                new ReplicaMetrics(
                    ReplicaState::Retrying,
                    lastFailureAt: 2_000,
                    consecutiveFailures: 4,
                    session: ReplicaSession::Shared,
                ),
            ],
            [
                $snapshot->replica,
                $snapshot->sharedSync,
            ],
        );
    }

    #[DataProvider('stores')]
    public function test_the_gauges_are_the_sum_of_every_worker(string $storeKind): void
    {
        $store = $this->storeOf($storeKind);

        $one = $this->workerOn(
            $store,
            0,
        );
        $one->record(ConnectionObservation::Opened);
        $one->record(ConnectionObservation::Opened);
        $one->record(new OperationStartedObservation(OperationType::Search));

        $two = $this->workerOn(
            $store,
            1,
        );
        $two->record(ConnectionObservation::Opened);
        $two->record(new OperationStartedObservation(OperationType::Search));

        $snapshot = $two->snapshot();

        self::assertSame(
            3,
            $snapshot->connections->active,
        );
        self::assertSame(
            ['search' => 2],
            $snapshot->operationsInProgress,
        );
    }

    #[DataProvider('stores')]
    public function test_a_restarted_worker_discards_the_gauges_its_predecessor_left_behind(string $storeKind): void
    {
        $store = $this->storeOf($storeKind);

        $killed = $this->workerOn(
            $store,
            0,
        );
        $killed->record(ConnectionObservation::Opened);
        $killed->record(ConnectionObservation::Opened);
        $killed->record(new OperationStartedObservation(OperationType::Search));

        $this->workerOn(
            $store,
            1,
        )->record(ConnectionObservation::Opened);

        $snapshot = $this->workerOn(
            $store,
            0,
        )->snapshot();

        self::assertSame(
            1,
            $snapshot->connections->active,
        );
        self::assertSame(
            [],
            $snapshot->operationsInProgress,
        );
    }

    #[DataProvider('stores')]
    public function test_a_restarted_worker_leaves_the_cumulative_counters_alone(string $storeKind): void
    {
        $store = $this->storeOf($storeKind);

        $killed = $this->workerOn(
            $store,
            0,
        );
        $killed->record(ConnectionObservation::Opened);
        $killed->record(ConnectionObservation::Rejected);

        $connections = $this->workerOn(
            $store,
            0,
        )->snapshot()->connections;

        self::assertSame(
            [1, 1],
            [
                $connections->total,
                $connections->rejected,
            ],
        );
    }

    #[DataProvider('stores')]
    public function test_one_reload_of_a_pool_is_counted_once_rather_than_once_per_worker(string $storeKind): void
    {
        $store = $this->storeOf($storeKind);

        foreach ([0, 1, 2, 3] as $workerId) {
            $this->workerOn(
                $store,
                $workerId,
            )->record(new ServerObservation(
                ServerTransition::Reloaded,
                1_000,
            ));
        }

        self::assertSame(
            1,
            (new StoredMetricsRecorder($store))->snapshot()->lifecycle->reloadCount,
        );
    }

    #[DataProvider('stores')]
    public function test_it_counts_the_workers_that_reported_for_duty(string $storeKind): void
    {
        $store = $this->storeOf($storeKind);

        foreach ([0, 1, 2] as $workerId) {
            $this->workerOn(
                $store,
                $workerId,
            );
        }

        self::assertSame(
            3,
            (new StoredMetricsRecorder($store))->snapshot()->lifecycle->workers,
        );
    }

    #[DataProvider('stores')]
    public function test_the_task_process_is_not_counted_as_a_worker(string $storeKind): void
    {
        $store = $this->storeOf($storeKind);
        $this->workerOn(
            $store,
            0,
        );
        $this->taskProcessOn(
            $store,
            1,
        );

        self::assertSame(
            1,
            (new StoredMetricsRecorder($store))->snapshot()->lifecycle->workers,
        );
    }

    #[DataProvider('stores')]
    public function test_a_restarted_task_process_shows_the_tasks_its_predecessor_ran_as_stopped(string $storeKind): void
    {
        $store = $this->storeOf($storeKind);
        $this->taskProcessOn(
            $store,
            2,
        )->record(new TaskObservation(
            'replica-sync',
            TaskState::Running,
            100,
        ));

        self::assertSame(
            TaskState::Stopped,
            $this->taskProcessOn(
                $store,
                2,
            )->snapshot()->tasks['replica-sync']->state ?? null,
        );
    }

    #[DataProvider('stores')]
    public function test_a_restarted_worker_does_not_add_to_the_worker_count_twice(string $storeKind): void
    {
        $store = $this->storeOf($storeKind);

        foreach ([0, 1, 0] as $workerId) {
            $this->workerOn(
                $store,
                $workerId,
            );
        }

        self::assertSame(
            2,
            (new StoredMetricsRecorder($store))->snapshot()->lifecycle->workers,
        );
    }

    #[DataProvider('stores')]
    public function test_a_restarted_worker_keeps_the_replica_times_its_predecessor_recorded(string $storeKind): void
    {
        $store = $this->storeOf($storeKind);

        $this->workerOn(
            $store,
            0,
        )->record(new ReplicaMetrics(
            ReplicaState::Retrying,
            1_000,
            2_000,
            3,
        ));

        $restarted = $this->workerOn(
            $store,
            0,
        );
        $restarted->record(new ReplicaMetrics(ReplicaState::Connecting));

        self::assertEquals(
            new ReplicaMetrics(
                ReplicaState::Connecting,
                1_000,
                2_000,
                0,
            ),
            $restarted->snapshot()->replica,
        );
    }

    #[DataProvider('stores')]
    public function test_a_restarted_worker_shows_the_replica_its_predecessor_ran_as_stopped(string $storeKind): void
    {
        $store = $this->storeOf($storeKind);

        $this->workerOn(
            $store,
            0,
        )->record(new ReplicaMetrics(
            ReplicaState::Persisting,
            1_000,
        ));

        self::assertEquals(
            new ReplicaMetrics(
                ReplicaState::Stopped,
                1_000,
            ),
            $this->workerOn(
                $store,
                0,
            )->snapshot()->replica,
        );
    }

    #[DataProvider('stores')]
    public function test_a_restarted_worker_shows_both_syncs_its_predecessor_ran_as_stopped(string $storeKind): void
    {
        $store = $this->storeOf($storeKind);
        $predecessor = $this->workerOn(
            $store,
            0,
        );
        $predecessor->record(new ReplicaMetrics(ReplicaState::Persisting));
        $predecessor->record(new ReplicaMetrics(
            ReplicaState::Persisting,
            session: ReplicaSession::Shared,
        ));

        $snapshot = $this->workerOn(
            $store,
            0,
        )->snapshot();

        self::assertSame(
            [
                ReplicaState::Stopped,
                ReplicaState::Stopped,
            ],
            [
                $snapshot->replica?->state,
                $snapshot->sharedSync?->state,
            ],
        );
    }

    #[DataProvider('stores')]
    public function test_another_worker_starting_leaves_the_replica_state_alone(string $storeKind): void
    {
        $store = $this->storeOf($storeKind);

        $replicaWorker = $this->workerOn(
            $store,
            1,
        );
        $replicaWorker->record(new ReplicaMetrics(ReplicaState::Persisting));

        $this->workerOn(
            $store,
            0,
        );

        self::assertSame(
            ReplicaState::Persisting,
            $replicaWorker->snapshot()->replica?->state,
        );
    }

    public function test_a_tasks_state_is_the_latest_it_recorded(): void
    {
        $this->subject->record(new TaskObservation(
            'replica-sync',
            TaskState::Running,
            100,
        ));
        $this->subject->record(new TaskObservation(
            'replica-sync',
            TaskState::Stopped,
            200,
        ));

        self::assertEquals(
            ['replica-sync' => new TaskMetrics(TaskState::Stopped)],
            $this->subject->snapshot()->tasks,
        );
    }

    public function test_a_tasks_failures_are_counted_with_the_latest_failure_time_kept(): void
    {
        $this->subject->record(new TaskObservation(
            'replica-sync',
            TaskState::Failed,
            300,
        ));
        $this->subject->record(new TaskObservation(
            'replica-sync',
            TaskState::Failed,
            200,
        ));

        self::assertEquals(
            ['replica-sync' => new TaskMetrics(
                TaskState::Failed,
                failures: 2,
                lastFailureAt: 300,
            )],
            $this->subject->snapshot()->tasks,
        );
    }

    public function test_a_tasks_restarts_are_counted_and_its_first_start_is_not(): void
    {
        $this->subject->record(new TaskObservation(
            'replica-sync',
            TaskState::Running,
            100,
        ));
        $this->subject->record(new TaskObservation(
            'replica-sync',
            TaskState::Running,
            200,
            isRestart: true,
        ));

        self::assertSame(
            1,
            $this->subject->snapshot()->tasks['replica-sync']->restarts ?? null,
        );
    }

    #[DataProvider('stores')]
    public function test_a_restarted_worker_shows_the_tasks_its_predecessor_ran_as_stopped_and_keeps_their_counts(
        string $storeKind,
    ): void {
        $store = $this->storeOf($storeKind);
        $predecessor = $this->workerOn(
            $store,
            0,
        );
        $predecessor->record(new TaskObservation(
            'replica-sync',
            TaskState::Failed,
            500,
        ));
        $predecessor->record(new TaskObservation(
            'replica-sync',
            TaskState::Running,
            600,
            isRestart: true,
        ));

        $successor = $this->workerOn(
            $store,
            0,
        );

        self::assertEquals(
            ['replica-sync' => new TaskMetrics(
                TaskState::Stopped,
                failures: 1,
                restarts: 1,
                lastFailureAt: 500,
            )],
            $successor->snapshot()->tasks,
        );
    }

    #[DataProvider('stores')]
    public function test_another_worker_starting_leaves_the_task_state_alone(string $storeKind): void
    {
        $store = $this->storeOf($storeKind);
        $taskWorker = $this->workerOn(
            $store,
            1,
        );
        $taskWorker->record(new TaskObservation(
            'replica-sync',
            TaskState::Running,
            100,
        ));

        $this->workerOn(
            $store,
            0,
        );

        self::assertSame(
            TaskState::Running,
            $taskWorker->snapshot()->tasks['replica-sync']->state ?? null,
        );
    }

    /**
     * @return iterable<string, array{ReplicaState}>
     */
    public static function replicaStates(): iterable
    {
        foreach (ReplicaState::cases() as $state) {
            yield $state->value => [$state];
        }
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function stores(): iterable
    {
        yield 'process memory' => ['array'];
        yield 'shared table' => ['swoole'];
    }

    private function storeOf(string $kind): MetricsStoreInterface
    {
        if ($kind !== 'swoole') {
            return new ArrayMetricsStore();
        }

        $this->requireSwoole();

        return new SwooleTableMetricsStore(1024);
    }

    private function workerOn(
        MetricsStoreInterface $store,
        int $workerId,
    ): StoredMetricsRecorder {
        $worker = new StoredMetricsRecorder($store);
        $worker->beginWorker($workerId);

        return $worker;
    }

    private function taskProcessOn(
        MetricsStoreInterface $store,
        int $processId,
    ): StoredMetricsRecorder {
        $taskProcess = new StoredMetricsRecorder($store);
        $taskProcess->beginTaskProcess($processId);

        return $taskProcess;
    }

    private function observe(
        OperationType $operation,
        bool $succeeded = true,
        float $durationSeconds = 0.01,
        int $resultCode = ResultCode::SUCCESS,
        ?string $bindMethod = null,
        ?string $searchScope = null,
    ): void {
        $this->subject->record(new OperationObservation(
            operation: $operation,
            succeeded: $succeeded,
            durationSeconds: $durationSeconds,
            resultCode: $resultCode,
            bindMethod: $bindMethod,
            searchScope: $searchScope,
        ));
    }
}
