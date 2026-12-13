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
use FreeDSx\Ldap\Server\Metrics\Observation\ConnectionObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\OperationObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\OperationStartedObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaState;
use FreeDSx\Ldap\Server\Metrics\Observation\ServerObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\ServerTransition;
use FreeDSx\Ldap\Server\Metrics\Observation\TrafficObservation;
use FreeDSx\Ldap\Server\Metrics\Recorder\SwooleTableMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Snapshot\MetricsSnapshot;
use FreeDSx\Ldap\Server\Metrics\Snapshot\ReplicaMetrics;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\Metrics\UntrackedObservation;

final class SwooleTableMetricsRecorderTest extends TestCase
{
    use RequiresExtensionsTrait;

    private SwooleTableMetricsRecorder $subject;

    protected function setUp(): void
    {
        $this->requireSwoole();

        $this->subject = new SwooleTableMetricsRecorder(SwooleTableMetricsRecorder::createTable(1024));
    }

    public function test_it_starts_empty(): void
    {
        $snapshot = $this->subject->snapshot();

        self::assertSame(
            0,
            $snapshot->operations->total(),
        );
        self::assertSame(
            0,
            $snapshot->connections->total,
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

    public function test_it_counts_operations_by_type(): void
    {
        $this->observe(OperationType::Search);
        $this->observe(OperationType::Search);
        $this->observe(OperationType::Bind);

        $operations = $this->subject->snapshot()->operations;

        self::assertSame(
            2,
            $operations->counts[OperationType::Search->value],
        );
        self::assertSame(
            1,
            $operations->counts[OperationType::Bind->value],
        );
        self::assertSame(
            3,
            $operations->total(),
        );
    }

    public function test_it_counts_only_failed_operations_as_errors(): void
    {
        $this->observe(OperationType::Search);
        $this->observe(
            OperationType::Search,
            succeeded: false,
        );

        $operations = $this->subject->snapshot()->operations;

        self::assertSame(
            1,
            $operations->errors[OperationType::Search->value],
        );
        self::assertSame(
            1,
            $operations->totalErrors(),
        );
    }

    public function test_it_sums_durations_back_into_seconds(): void
    {
        $this->observe(
            OperationType::Search,
            durationSeconds: 0.25,
        );
        $this->observe(
            OperationType::Search,
            durationSeconds: 0.5,
        );

        self::assertEqualsWithDelta(
            0.75,
            $this->subject->snapshot()->operations->durationSeconds[OperationType::Search->value],
            0.000001,
        );
    }

    public function test_it_counts_result_codes_bind_methods_and_scopes(): void
    {
        $this->observe(
            OperationType::Bind,
            resultCode: 49,
            bindMethod: 'simple',
        );
        $this->observe(
            OperationType::Search,
            searchScope: 'subtree',
        );

        $operations = $this->subject->snapshot()->operations;

        self::assertSame(
            1,
            $operations->resultCodeCounts[49],
        );
        self::assertSame(
            1,
            $operations->bindCounts['simple'],
        );
        self::assertSame(
            1,
            $operations->searchScopeCounts['subtree'],
        );
    }

    public function test_an_operation_in_flight_is_counted_until_it_completes(): void
    {
        $this->subject->record(new OperationStartedObservation(OperationType::Search));
        $this->subject->record(new OperationStartedObservation(OperationType::Search));

        self::assertSame(
            2,
            $this->subject->snapshot()->operationsInProgress[OperationType::Search->value],
        );

        $this->observe(OperationType::Search);

        self::assertSame(
            1,
            $this->subject->snapshot()->operationsInProgress[OperationType::Search->value],
        );
    }

    public function test_an_unmatched_completion_does_not_report_a_negative_gauge(): void
    {
        // A worker killed mid-operation leaves the decrement without its increment.
        $this->observe(OperationType::Search);

        self::assertArrayNotHasKey(
            OperationType::Search->value,
            $this->subject->snapshot()->operationsInProgress,
        );
    }

    public function test_an_operation_that_is_no_longer_running_is_not_reported_as_in_flight(): void
    {
        $this->subject->record(new OperationStartedObservation(OperationType::Search));
        $this->observe(OperationType::Search);

        self::assertSame(
            [],
            $this->subject->snapshot()->operationsInProgress,
        );
    }

    public function test_the_gauges_are_the_sum_of_every_worker(): void
    {
        $table = SwooleTableMetricsRecorder::createTable(1024);

        $one = new SwooleTableMetricsRecorder($table);
        $one->beginWorker(0);
        $one->record(ConnectionObservation::Opened);
        $one->record(ConnectionObservation::Opened);
        $one->record(new OperationStartedObservation(OperationType::Search));

        $two = new SwooleTableMetricsRecorder($table);
        $two->beginWorker(1);
        $two->record(ConnectionObservation::Opened);
        $two->record(new OperationStartedObservation(OperationType::Search));

        $snapshot = $two->snapshot();

        self::assertSame(
            3,
            $snapshot->connections->active,
        );
        self::assertSame(
            2,
            $snapshot->operationsInProgress[OperationType::Search->value],
        );
    }

    public function test_a_restarted_worker_discards_what_its_predecessor_left_behind(): void
    {
        $table = SwooleTableMetricsRecorder::createTable(1024);

        $killed = new SwooleTableMetricsRecorder($table);
        $killed->beginWorker(0);
        $killed->record(ConnectionObservation::Opened);
        $killed->record(ConnectionObservation::Opened);
        $killed->record(new OperationStartedObservation(OperationType::Search));

        $survivor = new SwooleTableMetricsRecorder($table);
        $survivor->beginWorker(1);
        $survivor->record(ConnectionObservation::Opened);

        // The pool restarts the dead worker, which reuses its id and never ran its decrements.
        $restarted = new SwooleTableMetricsRecorder($table);
        $restarted->beginWorker(0);

        $snapshot = $restarted->snapshot();

        self::assertSame(
            1,
            $snapshot->connections->active,
        );
        self::assertSame(
            0,
            $snapshot->operationsInProgress[OperationType::Search->value] ?? 0,
        );
    }

    public function test_a_restarted_worker_leaves_the_cumulative_counters_alone(): void
    {
        $table = SwooleTableMetricsRecorder::createTable(1024);

        $killed = new SwooleTableMetricsRecorder($table);
        $killed->beginWorker(0);
        $killed->record(ConnectionObservation::Opened);
        $killed->record(ConnectionObservation::Rejected);

        $restarted = new SwooleTableMetricsRecorder($table);
        $restarted->beginWorker(0);

        $connections = $restarted->snapshot()->connections;

        self::assertSame(
            1,
            $connections->total,
        );
        self::assertSame(
            1,
            $connections->rejected,
        );
    }

    public function test_one_reload_of_a_pool_is_counted_once_rather_than_once_per_worker(): void
    {
        $table = SwooleTableMetricsRecorder::createTable(1024);

        foreach ([0, 1, 2, 3] as $workerId) {
            $worker = new SwooleTableMetricsRecorder($table);
            $worker->beginWorker($workerId);
            $worker->record(new ServerObservation(
                ServerTransition::Reloaded,
                1_000,
            ));
        }

        self::assertSame(
            1,
            (new SwooleTableMetricsRecorder($table))->snapshot()->lifecycle->reloadCount,
        );
    }

    public function test_it_counts_the_workers_that_reported_for_duty(): void
    {
        $table = SwooleTableMetricsRecorder::createTable(1024);

        foreach ([0, 1, 2] as $workerId) {
            (new SwooleTableMetricsRecorder($table))->beginWorker($workerId);
        }

        self::assertSame(
            3,
            (new SwooleTableMetricsRecorder($table))->snapshot()->lifecycle->workers,
        );
    }

    public function test_a_restarted_worker_does_not_add_to_the_worker_count_twice(): void
    {
        $table = SwooleTableMetricsRecorder::createTable(1024);

        (new SwooleTableMetricsRecorder($table))->beginWorker(0);
        (new SwooleTableMetricsRecorder($table))->beginWorker(1);

        // The pool restarts a killed worker under the id it already had.
        (new SwooleTableMetricsRecorder($table))->beginWorker(0);

        self::assertSame(
            2,
            (new SwooleTableMetricsRecorder($table))->snapshot()->lifecycle->workers,
        );
    }

    public function test_it_tracks_connections_opening_and_closing(): void
    {
        $this->subject->record(ConnectionObservation::Opened);
        $this->subject->record(ConnectionObservation::Opened);
        $this->subject->record(ConnectionObservation::Closed);
        $this->subject->record(ConnectionObservation::Rejected);

        $connections = $this->subject->snapshot()->connections;

        self::assertSame(
            2,
            $connections->total,
        );
        self::assertSame(
            1,
            $connections->active,
        );
        self::assertSame(
            1,
            $connections->rejected,
        );
    }

    public function test_it_counts_connections_closed_because_a_request_took_too_long_to_arrive(): void
    {
        $this->subject->record(ConnectionObservation::ReadTimeout);
        $this->subject->record(ConnectionObservation::ReadTimeout);

        self::assertSame(
            2,
            $this->subject->snapshot()->connections->readTimeouts,
        );
    }

    public function test_closing_more_connections_than_were_opened_does_not_report_a_negative_gauge(): void
    {
        $this->subject->record(ConnectionObservation::Closed);

        self::assertSame(
            0,
            $this->subject->snapshot()->connections->active,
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
            120,
            $traffic->bytesSent,
        );
        self::assertSame(
            60,
            $traffic->bytesReceived,
        );
        self::assertSame(
            4,
            $traffic->entriesReturned,
        );
    }

    public function test_the_first_worker_to_report_the_start_time_wins(): void
    {
        $this->subject->record(new ServerObservation(
            ServerTransition::Started,
            1000,
        ));
        $this->subject->record(new ServerObservation(
            ServerTransition::Started,
            2000,
        ));

        self::assertSame(
            1000,
            $this->subject->snapshot()->lifecycle->startedAt,
        );
    }

    public function test_reloads_are_counted_and_the_latest_time_kept(): void
    {
        $this->subject->record(new ServerObservation(
            ServerTransition::Reloaded,
            1000,
        ));
        $this->subject->record(new ServerObservation(
            ServerTransition::Reloaded,
            2000,
        ));

        $lifecycle = $this->subject->snapshot()->lifecycle;

        self::assertSame(
            2,
            $lifecycle->reloadCount,
        );
        self::assertSame(
            2000,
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

    public function test_a_restarted_worker_keeps_the_replica_times_its_predecessor_recorded(): void
    {
        $table = SwooleTableMetricsRecorder::createTable(1024);

        $killed = new SwooleTableMetricsRecorder($table);
        $killed->beginWorker(0);
        $killed->record(new ReplicaMetrics(
            ReplicaState::Retrying,
            1_000,
            2_000,
            3,
        ));

        $restarted = new SwooleTableMetricsRecorder($table);
        $restarted->beginWorker(0);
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

    public function test_a_restarted_worker_shows_the_replica_its_predecessor_ran_as_stopped(): void
    {
        $table = SwooleTableMetricsRecorder::createTable(1024);

        $killed = new SwooleTableMetricsRecorder($table);
        $killed->beginWorker(0);
        $killed->record(new ReplicaMetrics(
            ReplicaState::Persisting,
            1_000,
        ));

        $restarted = new SwooleTableMetricsRecorder($table);
        $restarted->beginWorker(0);

        self::assertEquals(
            new ReplicaMetrics(
                ReplicaState::Stopped,
                1_000,
            ),
            $restarted->snapshot()->replica,
        );
    }

    public function test_another_worker_starting_leaves_the_replica_state_alone(): void
    {
        $table = SwooleTableMetricsRecorder::createTable(1024);

        $replicaWorker = new SwooleTableMetricsRecorder($table);
        $replicaWorker->beginWorker(1);
        $replicaWorker->record(new ReplicaMetrics(ReplicaState::Persisting));

        (new SwooleTableMetricsRecorder($table))->beginWorker(0);

        self::assertSame(
            ReplicaState::Persisting,
            $replicaWorker->snapshot()->replica?->state,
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

    public function test_two_recorders_on_one_table_report_combined_totals(): void
    {
        // Stands in for two workers sharing the table the pool created before forking.
        $table = SwooleTableMetricsRecorder::createTable(1024);
        $workerOne = new SwooleTableMetricsRecorder($table);
        $workerTwo = new SwooleTableMetricsRecorder($table);

        $workerOne->record(ConnectionObservation::Opened);
        $workerTwo->record(ConnectionObservation::Opened);
        $workerOne->record(new OperationObservation(
            operation: OperationType::Search,
            succeeded: true,
            durationSeconds: 0.1,
            resultCode: 0,
        ));
        $workerTwo->record(new OperationObservation(
            operation: OperationType::Search,
            succeeded: true,
            durationSeconds: 0.1,
            resultCode: 0,
        ));

        $snapshot = $workerOne->snapshot();

        self::assertSame(
            2,
            $snapshot->connections->total,
        );
        self::assertSame(
            2,
            $snapshot->operations->counts[OperationType::Search->value],
        );
    }

    private function observe(
        OperationType $operation,
        bool $succeeded = true,
        float $durationSeconds = 0.01,
        int $resultCode = 0,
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
