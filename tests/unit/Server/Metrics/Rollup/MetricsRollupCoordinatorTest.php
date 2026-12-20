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
use FreeDSx\Ldap\Server\Metrics\Observation\JournalObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\OperationObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaSession;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaState;
use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsDelta;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsDeltaMessage;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsRollupCoordinator;
use FreeDSx\Ldap\Server\Metrics\Snapshot\ReplicaMetrics;
use FreeDSx\Ldap\Server\System\Process\Channel\ChildChannel;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresOperatingSystemTrait;
use Tests\Support\FreeDSx\Ldap\Server\Metrics\StoredMetrics;

final class MetricsRollupCoordinatorTest extends TestCase
{
    use RequiresOperatingSystemTrait;

    private StoredMetricsRecorder $childRecorder;

    private StoredMetricsRecorder $parentRecorder;

    private MetricsRollupCoordinator $child;

    private MetricsRollupCoordinator $parent;

    protected function setUp(): void
    {
        $this->requireUnix('The rollup uses a UNIX socket pair, unavailable on Windows; it is Linux/PCNTL-only.');

        $childMetrics = new StoredMetrics();
        $parentMetrics = new StoredMetrics();
        $this->childRecorder = $childMetrics->recorder;
        $this->parentRecorder = $parentMetrics->recorder;
        $this->child = $childMetrics->rollup();
        $this->parent = $parentMetrics->rollup();
    }

    public function test_a_sub_threshold_flush_defers_the_send_until_finish(): void
    {
        $channel = $this->child->openChannel();
        $this->child->enterChild($channel);

        $this->childRecorder->record(new OperationObservation(
            OperationType::Search,
            true,
            0.5,
            ResultCode::SUCCESS,
        ));
        $this->child->flush();
        $this->parent->collect($channel);

        self::assertSame(
            [],
            $this->parentRecorder->snapshot()->operations->counts,
        );

        $this->child->finish();
        $this->parent->collect($channel);

        self::assertSame(
            ['search' => 1],
            $this->parentRecorder->snapshot()->operations->counts,
        );
    }

    public function test_reaching_the_op_batch_threshold_sends_without_finish(): void
    {
        $channel = $this->child->openChannel();
        $this->child->enterChild($channel);

        // FLUSH_OPS = 256; the 256th flush crosses the batch and sends the accumulated delta.
        for ($i = 0; $i < 256; $i++) {
            $this->childRecorder->record(new OperationObservation(
                OperationType::Search,
                true,
                0.1,
                ResultCode::SUCCESS,
            ));
            $this->child->flush();
        }
        $this->parent->collect($channel);

        self::assertSame(
            ['search' => 256],
            $this->parentRecorder->snapshot()->operations->counts,
        );
    }

    public function test_the_time_interval_triggers_a_send_between_ops(): void
    {
        $channel = $this->child->openChannel();
        $this->child->enterChild($channel);

        $this->childRecorder->record(new OperationObservation(
            OperationType::Search,
            true,
            0.1,
            ResultCode::SUCCESS,
        ));
        $this->child->flush();

        // Past FLUSH_INTERVAL_SECONDS (0.1s), the next flush sends even though the op count is far below the batch.
        usleep(120000);

        $this->childRecorder->record(new OperationObservation(
            OperationType::Search,
            true,
            0.1,
            ResultCode::SUCCESS,
        ));
        $this->child->flush();
        $this->parent->collect($channel);

        self::assertSame(
            ['search' => 2],
            $this->parentRecorder->snapshot()->operations->counts,
        );
    }

    public function test_entering_a_child_clears_operations_inherited_from_the_parent(): void
    {
        $channel = $this->child->openChannel();

        $this->childRecorder->record(new OperationObservation(
            OperationType::Search,
            true,
            0.5,
            ResultCode::SUCCESS,
        ));
        $this->child->enterChild($channel);
        $this->child->flush();
        $this->parent->collect($channel);

        self::assertSame(
            [],
            $this->parentRecorder->snapshot()->operations->counts,
        );
    }

    public function test_operations_while_the_parent_is_not_reading_merge_into_the_next_frame(): void
    {
        $channel = $this->child->openChannel();
        $this->child->enterChild($channel);
        $this->fill($channel);

        for ($i = 0; $i < 3; $i++) {
            $this->childRecorder->record(new OperationObservation(
                OperationType::Search,
                true,
                0.1,
                ResultCode::SUCCESS,
            ));
            usleep(120000);
            $this->child->flush();
        }
        $this->parent->collect($channel);
        $this->child->finish();
        $this->parent->collect($channel);

        self::assertSame(
            ['search' => 3],
            $this->parentRecorder->snapshot()->operations->counts,
        );
    }

    public function test_finishing_while_the_parent_is_not_reading_gives_up_rather_than_hanging(): void
    {
        $channel = $this->child->openChannel();
        $this->child->enterChild($channel);
        $this->fill($channel);
        $startedAt = microtime(true);

        $this->child->finish();

        self::assertLessThan(
            2.0,
            microtime(true) - $startedAt,
        );
    }

    public function test_finishing_flushes_remaining_operations_and_signals_eof(): void
    {
        $channel = $this->child->openChannel();
        $this->child->enterChild($channel);

        $this->childRecorder->record(new OperationObservation(
            OperationType::Bind,
            true,
            0.1,
            ResultCode::SUCCESS,
        ));
        $this->child->finish();
        $this->parent->collect($channel);

        self::assertSame(
            ['bind' => 1],
            $this->parentRecorder->snapshot()->operations->counts,
        );
        self::assertSame(
            [],
            $channel->receive(),
        );
    }

    public function test_a_childs_journal_prunes_roll_up_when_it_finishes(): void
    {
        $channel = $this->child->openChannel();
        $this->child->enterChild($channel);

        $this->childRecorder->record(JournalObservation::PruneSucceeded);
        $this->child->finish();
        $this->parent->collect($channel);

        self::assertSame(
            1,
            $this->parentRecorder->snapshot()->journal->pruneSuccesses,
        );
    }

    public function test_flushing_now_sends_without_waiting_for_a_batch(): void
    {
        $channel = $this->child->openChannel();
        $this->child->enterChild($channel);

        $this->childRecorder->record(new ReplicaMetrics(ReplicaState::Persisting));
        $this->child->flushNow();
        $this->parent->collect($channel);

        self::assertSame(
            ReplicaState::Persisting,
            $this->parentRecorder->snapshot()->replica?->state,
        );
    }

    public function test_operations_the_parent_has_not_taken_are_due_within_the_batch_interval(): void
    {
        $channel = $this->child->openChannel();
        $this->child->enterChild($channel);
        $before = $this->child->dueIn();
        $this->fill($channel);

        $this->childRecorder->record(new OperationObservation(
            OperationType::Search,
            true,
            0.1,
            ResultCode::SUCCESS,
        ));
        $this->child->flush();
        $waiting = $this->child->dueIn();

        self::assertNull($before);
        self::assertNotNull($waiting);
        self::assertGreaterThanOrEqual(
            0.0,
            $waiting,
        );
        self::assertLessThanOrEqual(
            0.1,
            $waiting,
        );
    }

    public function test_nothing_is_due_once_the_waiting_operations_are_sent(): void
    {
        $channel = $this->child->openChannel();
        $this->child->enterChild($channel);

        $this->childRecorder->record(new OperationObservation(
            OperationType::Search,
            true,
            0.1,
            ResultCode::SUCCESS,
        ));
        $this->child->flush();
        $this->child->flushNow();

        self::assertNull($this->child->dueIn());
    }

    public function test_releasing_a_child_that_left_its_replica_running_shows_the_replica_stopped(): void
    {
        $channel = $this->child->openChannel();
        $this->child->enterChild($channel);

        $this->childRecorder->record(new ReplicaMetrics(
            ReplicaState::Retrying,
            1_000,
            2_000,
            3,
        ));
        $this->child->flushNow();
        $this->parent->release($channel);

        self::assertEquals(
            new ReplicaMetrics(
                ReplicaState::Stopped,
                1_000,
                2_000,
                3,
            ),
            $this->parentRecorder->snapshot()->replica,
        );
    }

    public function test_releasing_another_child_leaves_the_replica_state_alone(): void
    {
        $replicaChannel = $this->child->openChannel();
        $this->child->enterChild($replicaChannel);
        $this->childRecorder->record(new ReplicaMetrics(ReplicaState::Persisting));
        $this->child->flushNow();
        $this->parent->collect($replicaChannel);

        $this->parent->release($this->child->openChannel());

        self::assertSame(
            ReplicaState::Persisting,
            $this->parentRecorder->snapshot()->replica?->state,
        );
    }

    public function test_releasing_the_shared_configuration_sync_child_stops_only_that_sync(): void
    {
        $dataChannel = $this->child->openChannel();
        $this->child->enterChild($dataChannel);
        $this->childRecorder->record(new ReplicaMetrics(ReplicaState::Persisting));
        $this->child->flushNow();
        $this->parent->collect($dataChannel);

        $sharedChannel = $this->child->openChannel();
        $this->child->enterChild($sharedChannel);
        $this->childRecorder->record(new ReplicaMetrics(
            ReplicaState::Persisting,
            1_000,
            session: ReplicaSession::Shared,
        ));
        $this->child->flushNow();
        $this->parent->release($sharedChannel);

        $snapshot = $this->parentRecorder->snapshot();

        self::assertEquals(
            [
                ReplicaState::Persisting,
                new ReplicaMetrics(
                    ReplicaState::Stopped,
                    1_000,
                    session: ReplicaSession::Shared,
                ),
            ],
            [
                $snapshot->replica?->state,
                $snapshot->sharedSync,
            ],
        );
    }

    private function fill(ChildChannel $channel): void
    {
        while ($channel->send(new MetricsDeltaMessage(new MetricsDelta()))) {
        }
    }
}
