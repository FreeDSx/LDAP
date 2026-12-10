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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Process\Child;

use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Metrics\Observation\OperationObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaState;
use FreeDSx\Ldap\Server\Metrics\Recorder\InMemoryMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsDelta;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsDeltaMessage;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsRollupCoordinator;
use FreeDSx\Ldap\Server\Metrics\Snapshot\ReplicaMetrics;
use FreeDSx\Ldap\Server\System\Process\Channel\ChildChannel;
use FreeDSx\Ldap\Server\System\Process\Child\ChildReporter;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;

final class ChildReporterTest extends TestCase
{
    use RequiresExtensionsTrait;

    private InMemoryMetricsRecorder $recorder;

    private ChildChannel $channel;

    private ChildReporter $subject;

    protected function setUp(): void
    {
        $this->requirePcntl();

        $this->recorder = new InMemoryMetricsRecorder();
        $rollup = new MetricsRollupCoordinator($this->recorder);
        $this->channel = $rollup->openChannel();

        $this->subject = new ChildReporter(
            $this->channel,
            $rollup,
        );
    }

    public function test_the_parent_keeps_only_the_end_it_reads(): void
    {
        $this->subject->inParent();

        self::assertFalse($this->channel->send(new MetricsDeltaMessage(new MetricsDelta())));
    }

    public function test_a_failed_fork_closes_the_channel(): void
    {
        $this->subject->close();

        self::assertFalse($this->channel->send(new MetricsDeltaMessage(new MetricsDelta())));
    }

    public function test_the_parent_collects_what_the_child_has_reported_so_far_and_keeps_listening(): void
    {
        $this->reportOneSearch();
        $this->subject->collect();
        $this->reportOneSearch();
        $this->subject->collect();

        self::assertSame(
            ['search' => 2],
            $this->recorder->snapshot()->operations->counts,
        );
    }

    public function test_releasing_an_exited_child_collects_its_last_report_and_closes_the_channel(): void
    {
        $this->reportOneSearch();

        $this->subject->release();

        self::assertSame(
            ['search' => 1],
            $this->recorder->snapshot()->operations->counts,
        );
        self::assertFalse($this->channel->send(new MetricsDeltaMessage(new MetricsDelta())));
    }

    public function test_releasing_an_exited_child_shows_a_replica_it_left_running_as_stopped(): void
    {
        $childRecorder = new InMemoryMetricsRecorder();
        $childRecorder->replicaObserved(new ReplicaMetrics(ReplicaState::Persisting));
        $this->channel->send(new MetricsDeltaMessage($childRecorder->takeDelta()));

        $this->subject->release();

        self::assertSame(
            ReplicaState::Stopped,
            $this->recorder->snapshot()->replica?->state,
        );
    }

    private function reportOneSearch(): void
    {
        $childRecorder = new InMemoryMetricsRecorder();
        $childRecorder->operationObserved(new OperationObservation(
            OperationType::Search,
            true,
            0.1,
            ResultCode::SUCCESS,
        ));
        $this->channel->send(new MetricsDeltaMessage($childRecorder->takeDelta()));
    }
}
