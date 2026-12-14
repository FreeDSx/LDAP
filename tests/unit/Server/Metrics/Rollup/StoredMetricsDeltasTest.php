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

namespace Tests\Unit\FreeDSx\Ldap\Server\Metrics\Rollup;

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
use FreeDSx\Ldap\Server\Metrics\Observation\TrafficObservation;
use FreeDSx\Ldap\Server\Metrics\Recorder\MetricKey;
use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsDelta;
use FreeDSx\Ldap\Server\Metrics\Rollup\StoredMetricsDeltas;
use FreeDSx\Ldap\Server\Metrics\Snapshot\ReplicaMetrics;
use FreeDSx\Ldap\Server\Metrics\Store\ArrayMetricsStore;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Metrics\StoredMetrics;

final class StoredMetricsDeltasTest extends TestCase
{
    private StoredMetricsRecorder $recorder;

    private StoredMetricsDeltas $subject;

    protected function setUp(): void
    {
        $store = new ArrayMetricsStore();
        $this->recorder = new StoredMetricsRecorder($store);
        $this->subject = new StoredMetricsDeltas(
            $store,
            $this->recorder,
        );
    }

    public function test_taking_a_delta_returns_each_counter_and_resets_it(): void
    {
        $this->recorder->record(new OperationObservation(
            OperationType::Search,
            false,
            0.5,
            ResultCode::NO_SUCH_OBJECT,
            searchScope: 'sub',
        ));
        $this->recorder->record(new TrafficObservation(bytesSent: 120));
        $this->recorder->record(JournalObservation::PruneSucceeded);
        $this->recorder->record(ConnectionObservation::IdleTimeout);

        self::assertSame(
            [
                MetricKey::operations(OperationType::Search) => 1,
                MetricKey::operationMicros(OperationType::Search) => 500_000,
                MetricKey::resultCode(ResultCode::NO_SUCH_OBJECT) => 1,
                MetricKey::operationErrors(OperationType::Search) => 1,
                MetricKey::searchScope('sub') => 1,
                MetricKey::BYTES_SENT => 120,
                MetricKey::BYTES_RECEIVED => 0,
                MetricKey::ENTRIES_RETURNED => 0,
                MetricKey::journal(JournalObservation::PruneSucceeded) => 1,
                MetricKey::connections(ConnectionObservation::IdleTimeout) => 1,
            ],
            $this->subject->take()->counters,
        );
        self::assertSame(
            [],
            $this->subject->take()->counters,
        );
    }

    public function test_a_delta_leaves_out_the_gauges_and_the_server_state(): void
    {
        $this->recorder->beginWorker(0);
        $this->recorder->record(ConnectionObservation::Opened);
        $this->recorder->record(new OperationStartedObservation(OperationType::Search));
        $this->recorder->record(new ServerObservation(
            ServerTransition::Started,
            1_000,
        ));
        $this->recorder->record(new ServerObservation(
            ServerTransition::Reloaded,
            2_000,
        ));

        self::assertSame(
            [MetricKey::connections(ConnectionObservation::Opened) => 1],
            $this->subject->take()->counters,
        );
    }

    public function test_resetting_drops_what_a_child_inherited_from_the_parent(): void
    {
        $this->recorder->record(ConnectionObservation::Opened);
        $this->recorder->record(ConnectionObservation::Rejected);
        $this->recorder->record(new ServerObservation(
            ServerTransition::Started,
            1_000,
        ));
        $this->recorder->record(new ServerObservation(
            ServerTransition::Reloaded,
            2_000,
        ));
        $this->recorder->record(new ReplicaMetrics(ReplicaState::Persisting));

        $this->subject->reset();
        $delta = $this->subject->take();

        self::assertSame(
            [
                [],
                [],
            ],
            [
                $delta->counters,
                $delta->replicas,
            ],
        );
    }

    public function test_resetting_keeps_the_gauges_and_the_server_state(): void
    {
        $this->recorder->record(ConnectionObservation::Opened);
        $this->recorder->record(new ServerObservation(
            ServerTransition::Started,
            1_000,
        ));

        $this->subject->reset();
        $snapshot = $this->recorder->snapshot();

        self::assertSame(
            [1, 0, 1_000],
            [
                $snapshot->connections->active,
                $snapshot->connections->total,
                $snapshot->lifecycle->startedAt,
            ],
        );
    }

    public function test_merging_a_delta_adds_it_to_the_totals(): void
    {
        $child = new StoredMetrics();
        $child->recorder->record(new OperationObservation(
            OperationType::Search,
            false,
            0.25,
            ResultCode::NO_SUCH_OBJECT,
            searchScope: 'sub',
        ));
        $child->recorder->record(new TrafficObservation(
            bytesSent: 90,
            entriesReturned: 3,
        ));
        $this->recorder->record(new OperationObservation(
            OperationType::Search,
            true,
            0.5,
            ResultCode::SUCCESS,
            searchScope: 'sub',
        ));
        $this->recorder->record(new TrafficObservation(
            bytesSent: 10,
            entriesReturned: 1,
        ));

        $this->subject->merge($child->deltas->take());

        $snapshot = $this->recorder->snapshot();
        self::assertSame(
            ['search' => 2],
            $snapshot->operations->counts,
        );
        self::assertSame(
            ['search' => 1],
            $snapshot->operations->errors,
        );
        self::assertSame(
            ['search' => 0.75],
            $snapshot->operations->durationSeconds,
        );
        self::assertSame(
            [
                ResultCode::SUCCESS => 1,
                ResultCode::NO_SUCH_OBJECT => 1,
            ],
            $snapshot->operations->resultCodeCounts,
        );
        self::assertSame(
            ['sub' => 2],
            $snapshot->operations->searchScopeCounts,
        );
        self::assertSame(
            [100, 4],
            [
                $snapshot->traffic->bytesSent,
                $snapshot->traffic->entriesReturned,
            ],
        );
    }

    public function test_a_delta_carries_the_replica_state_only_when_it_changed(): void
    {
        $state = new ReplicaMetrics(ReplicaState::Persisting);
        $this->recorder->record($state);

        self::assertEquals(
            [
                [$state],
                [],
            ],
            [
                $this->subject->take()->replicas,
                $this->subject->take()->replicas,
            ],
        );
    }

    public function test_a_delta_carries_the_state_of_each_sync_the_child_runs(): void
    {
        $data = new ReplicaMetrics(ReplicaState::Persisting);
        $shared = new ReplicaMetrics(
            ReplicaState::Retrying,
            lastFailureAt: 1_000,
            consecutiveFailures: 1,
            session: ReplicaSession::Shared,
        );
        $this->recorder->record($data);
        $this->recorder->record($shared);

        self::assertEquals(
            [
                $data,
                $shared,
            ],
            $this->subject->take()->replicas,
        );
    }

    public function test_merging_a_replica_state_keeps_the_later_times(): void
    {
        $this->recorder->record(new ReplicaMetrics(
            ReplicaState::Persisting,
            lastSuccessAt: 2_000,
            lastFailureAt: 1_500,
        ));

        $this->subject->merge(new MetricsDelta(replicas: [new ReplicaMetrics(
            ReplicaState::Retrying,
            lastSuccessAt: 1_000,
            lastFailureAt: 3_000,
            consecutiveFailures: 2,
        )]));

        self::assertEquals(
            new ReplicaMetrics(
                ReplicaState::Retrying,
                lastSuccessAt: 2_000,
                lastFailureAt: 3_000,
                consecutiveFailures: 2,
            ),
            $this->recorder->snapshot()->replica,
        );
    }

    public function test_merging_a_delta_without_a_replica_state_keeps_the_current_one(): void
    {
        $state = new ReplicaMetrics(
            ReplicaState::Persisting,
            lastSuccessAt: 2_000,
        );
        $this->recorder->record($state);

        $this->subject->merge(new MetricsDelta());

        self::assertEquals(
            $state,
            $this->recorder->snapshot()->replica,
        );
    }
}
