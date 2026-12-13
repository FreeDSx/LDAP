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
use FreeDSx\Ldap\Server\Metrics\Observation\ServerObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\ServerTransition;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaState;
use FreeDSx\Ldap\Server\Metrics\Observation\TrafficObservation;
use FreeDSx\Ldap\Server\Metrics\Recorder\InMemoryMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsDelta;
use FreeDSx\Ldap\Server\Metrics\Snapshot\ConnectionCloseMetrics;
use FreeDSx\Ldap\Server\Metrics\Snapshot\JournalMetrics;
use FreeDSx\Ldap\Server\Metrics\Snapshot\MetricsSnapshot;
use FreeDSx\Ldap\Server\Metrics\Snapshot\OperationMetrics;
use FreeDSx\Ldap\Server\Metrics\Snapshot\ReplicaMetrics;
use FreeDSx\Ldap\Server\Metrics\Snapshot\TrafficMetrics;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Metrics\UntrackedObservation;

final class InMemoryMetricsRecorderTest extends TestCase
{
    private InMemoryMetricsRecorder $subject;

    protected function setUp(): void
    {
        $this->subject = new InMemoryMetricsRecorder();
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
        $this->subject->record(new OperationObservation(
            OperationType::Search,
            true,
            0.5,
            ResultCode::SUCCESS,
        ));
        $this->subject->record(new OperationObservation(
            OperationType::Search,
            false,
            0.25,
            ResultCode::NO_SUCH_OBJECT,
        ));

        $operations = $this->subject->snapshot()->operations;

        self::assertSame(
            ['search' => 2],
            $operations->counts,
        );
        self::assertSame(
            ['search' => 1],
            $operations->errors,
        );
        self::assertSame(
            ['search' => 0.75],
            $operations->durationSeconds,
        );
        self::assertSame(
            [
                ResultCode::SUCCESS => 1,
                ResultCode::NO_SUCH_OBJECT => 1,
            ],
            $operations->resultCodeCounts,
        );
    }

    public function test_it_records_bind_method_and_search_scope_breakdowns(): void
    {
        $this->subject->record(new OperationObservation(
            OperationType::Bind,
            true,
            0.1,
            ResultCode::SUCCESS,
            bindMethod: 'anonymous',
        ));
        $this->subject->record(new OperationObservation(
            OperationType::Bind,
            true,
            0.1,
            ResultCode::SUCCESS,
            bindMethod: 'simple',
        ));
        $this->subject->record(new OperationObservation(
            OperationType::Search,
            true,
            0.1,
            ResultCode::SUCCESS,
            searchScope: 'sub',
        ));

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

    public function test_it_tracks_in_flight_operations_per_type_and_prunes_at_zero(): void
    {
        $this->subject->record(new OperationStartedObservation(OperationType::Search));
        $this->subject->record(new OperationStartedObservation(OperationType::Search));
        $this->subject->record(new OperationStartedObservation(OperationType::Bind));

        self::assertSame(
            ['search' => 2, 'bind' => 1],
            $this->subject->snapshot()->operationsInProgress,
        );

        $this->subject->record(new OperationObservation(
            OperationType::Search,
            true,
            0.1,
            ResultCode::SUCCESS,
        ));
        $this->subject->record(new OperationObservation(
            OperationType::Search,
            true,
            0.1,
            ResultCode::SUCCESS,
        ));

        self::assertSame(
            ['bind' => 1],
            $this->subject->snapshot()->operationsInProgress,
        );
    }

    public function test_observing_more_than_started_floors_the_in_flight_gauge(): void
    {
        $this->subject->record(new OperationObservation(
            OperationType::Search,
            true,
            0.1,
            ResultCode::SUCCESS,
        ));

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

    public function test_it_counts_rejected_and_timed_out_connections(): void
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

        $connections = $this->subject->snapshot()->connections;

        self::assertSame(
            1,
            $connections->rejected,
        );
        self::assertSame(
            2,
            $connections->writeTimeouts,
        );
        self::assertSame(
            1,
            $connections->idleTimeouts,
        );
        self::assertSame(
            3,
            $connections->readTimeouts,
        );
        self::assertSame(
            1,
            $connections->requestSizeExceeded,
        );
        self::assertSame(
            1,
            $connections->protocolErrors,
        );
    }

    public function test_taking_the_delta_returns_the_metrics_and_resets_them(): void
    {
        $this->subject->record(new OperationObservation(
            OperationType::Search,
            true,
            0.5,
            ResultCode::SUCCESS,
            searchScope: 'sub',
        ));
        $this->subject->record(new OperationObservation(
            OperationType::Bind,
            true,
            0.1,
            ResultCode::SUCCESS,
            bindMethod: 'simple',
        ));
        $this->subject->record(new TrafficObservation(
            bytesSent: 120,
            bytesReceived: 30,
            entriesReturned: 4,
        ));

        $delta = $this->subject->takeDelta();

        self::assertSame(
            ['search' => 1, 'bind' => 1],
            $delta->operations->counts,
        );
        self::assertSame(
            [ResultCode::SUCCESS => 2],
            $delta->operations->resultCodeCounts,
        );
        self::assertSame(
            ['simple' => 1],
            $delta->operations->bindCounts,
        );
        self::assertSame(
            ['sub' => 1],
            $delta->operations->searchScopeCounts,
        );
        self::assertSame(
            120,
            $delta->traffic->bytesSent,
        );
        self::assertSame(
            4,
            $delta->traffic->entriesReturned,
        );
        self::assertSame(
            [],
            $this->subject->takeDelta()->operations->counts,
        );
    }

    public function test_taking_the_delta_returns_the_journal_prunes_and_resets_them(): void
    {
        $this->subject->record(JournalObservation::PruneSucceeded);
        $this->subject->record(JournalObservation::PruneSucceeded);
        $this->subject->record(JournalObservation::PruneFailed);

        $journal = $this->subject->takeDelta()->journal;

        self::assertSame(
            2,
            $journal->pruneSuccesses,
        );
        self::assertSame(
            1,
            $journal->pruneFailures,
        );
        self::assertSame(
            0,
            $this->subject->takeDelta()->journal->pruneSuccesses,
        );
    }

    public function test_resetting_the_delta_clears_the_journal_prunes_a_child_inherited(): void
    {
        $this->subject->record(JournalObservation::PruneSucceeded);
        $this->subject->record(JournalObservation::PruneFailed);

        $this->subject->resetDelta();

        self::assertEquals(
            new JournalMetrics(),
            $this->subject->snapshot()->journal,
        );
    }

    public function test_merging_a_delta_adds_its_journal_prunes_to_the_totals(): void
    {
        $this->subject->record(JournalObservation::PruneSucceeded);

        $this->subject->mergeDelta(new MetricsDelta(journal: new JournalMetrics(
            pruneSuccesses: 2,
            pruneFailures: 1,
        )));

        self::assertEquals(
            new JournalMetrics(
                pruneSuccesses: 3,
                pruneFailures: 1,
            ),
            $this->subject->snapshot()->journal,
        );
    }

    public function test_taking_the_delta_returns_the_close_reasons_and_resets_them(): void
    {
        $this->subject->record(ConnectionObservation::IdleTimeout);
        $this->subject->record(ConnectionObservation::IdleTimeout);
        $this->subject->record(ConnectionObservation::ProtocolError);
        $this->subject->record(ConnectionObservation::Unavailable);

        $closes = $this->subject->takeDelta()->closes;

        self::assertEquals(
            new ConnectionCloseMetrics(
                idleTimeouts: 2,
                protocolErrors: 1,
                unavailable: 1,
            ),
            $closes,
        );
        self::assertEquals(
            new ConnectionCloseMetrics(),
            $this->subject->takeDelta()->closes,
        );
    }

    public function test_merging_a_delta_adds_its_close_reasons_to_the_totals(): void
    {
        $this->subject->record(ConnectionObservation::ReadTimeout);

        $this->subject->mergeDelta(new MetricsDelta(closes: new ConnectionCloseMetrics(
            writeTimeouts: 1,
            readTimeouts: 2,
            requestSizeExceeded: 3,
            unavailable: 4,
        )));

        $connections = $this->subject->snapshot()->connections;
        self::assertSame(
            [1, 3, 3, 4],
            [
                $connections->writeTimeouts,
                $connections->readTimeouts,
                $connections->requestSizeExceeded,
                $connections->unavailable,
            ],
        );
    }

    public function test_resetting_the_delta_clears_the_accumulators_but_keeps_connections(): void
    {
        $this->subject->record(new OperationObservation(
            OperationType::Search,
            true,
            0.5,
            ResultCode::SUCCESS,
        ));
        $this->subject->record(new TrafficObservation(bytesSent: 50));
        $this->subject->record(ConnectionObservation::Opened);

        $this->subject->resetDelta();

        $snapshot = $this->subject->snapshot();
        self::assertSame(
            [],
            $snapshot->operations->counts,
        );
        self::assertSame(
            0,
            $snapshot->traffic->bytesSent,
        );
        self::assertSame(
            1,
            $snapshot->connections->active,
        );
    }

    public function test_merging_a_delta_sums_into_the_totals(): void
    {
        $this->subject->record(new OperationObservation(
            OperationType::Search,
            true,
            0.5,
            ResultCode::SUCCESS,
        ));
        $this->subject->record(new TrafficObservation(
            bytesSent: 10,
            entriesReturned: 1,
        ));

        $this->subject->mergeDelta(new MetricsDelta(
            new OperationMetrics(
                counts: ['search' => 2, 'bind' => 1],
                errors: ['search' => 1],
                durationSeconds: ['search' => 0.25],
                resultCodeCounts: [ResultCode::SUCCESS => 2],
                bindCounts: ['anonymous' => 1],
                searchScopeCounts: ['sub' => 2],
            ),
            new TrafficMetrics(
                bytesSent: 90,
                bytesReceived: 5,
                entriesReturned: 3,
            ),
        ));

        $snapshot = $this->subject->snapshot();
        $operations = $snapshot->operations;

        self::assertSame(
            ['search' => 3, 'bind' => 1],
            $operations->counts,
        );
        self::assertSame(
            ['search' => 1],
            $operations->errors,
        );
        self::assertSame(
            ['search' => 0.75],
            $operations->durationSeconds,
        );
        self::assertSame(
            [ResultCode::SUCCESS => 3],
            $operations->resultCodeCounts,
        );
        self::assertSame(
            ['anonymous' => 1],
            $operations->bindCounts,
        );
        self::assertSame(
            ['sub' => 2],
            $operations->searchScopeCounts,
        );
        self::assertSame(
            100,
            $snapshot->traffic->bytesSent,
        );
        self::assertSame(
            4,
            $snapshot->traffic->entriesReturned,
        );
    }

    public function test_it_reports_no_replica_until_one_records_its_state(): void
    {
        self::assertNull($this->subject->snapshot()->replica);
    }

    public function test_the_latest_replica_state_replaces_the_one_before_it(): void
    {
        $latest = new ReplicaMetrics(
            ReplicaState::Retrying,
            1_000,
            2_000,
            2,
        );
        $this->subject->record(new ReplicaMetrics(ReplicaState::Connecting));
        $this->subject->record($latest);

        self::assertSame(
            $latest,
            $this->subject->snapshot()->replica,
        );
    }

    public function test_a_delta_carries_the_replica_state_only_when_it_changed(): void
    {
        $state = new ReplicaMetrics(ReplicaState::Persisting);
        $this->subject->record($state);

        self::assertSame(
            $state,
            $this->subject->takeDelta()->replica,
        );
        self::assertNull($this->subject->takeDelta()->replica);
    }

    public function test_resetting_the_delta_drops_a_replica_state_a_child_inherited(): void
    {
        $this->subject->record(new ReplicaMetrics(ReplicaState::Persisting));

        $this->subject->resetDelta();

        self::assertNull($this->subject->takeDelta()->replica);
    }

    public function test_merging_a_delta_replaces_the_replica_state_unless_it_carries_none(): void
    {
        $reported = new ReplicaMetrics(ReplicaState::Retrying);
        $this->subject->record(new ReplicaMetrics(ReplicaState::Persisting));

        $this->subject->mergeDelta(new MetricsDelta(replica: $reported));
        $this->subject->mergeDelta(new MetricsDelta());

        self::assertSame(
            $reported,
            $this->subject->snapshot()->replica,
        );
    }

    public function test_it_records_the_start_time_and_counts_reloads(): void
    {
        $this->subject->record(new ServerObservation(
            ServerTransition::Started,
            1_000,
        ));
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
            1_000,
            $lifecycle->startedAt,
        );
        self::assertSame(
            3_000,
            $lifecycle->lastReloadAt,
        );
        self::assertSame(
            2,
            $lifecycle->reloadCount,
        );
    }
}
