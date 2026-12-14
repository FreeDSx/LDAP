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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Pcntl;

use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Metrics\File\FileSnapshotWriter;
use FreeDSx\Ldap\Server\Metrics\File\SnapshotFile;
use FreeDSx\Ldap\Server\Metrics\File\SnapshotPublisher;
use FreeDSx\Ldap\Server\Metrics\Observation\ConnectionObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\OperationObservation;
use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsDeltaMessage;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsRollupCoordinator;
use FreeDSx\Ldap\Server\System\Process\Child\ChildProcess;
use FreeDSx\Ldap\Server\System\Process\Child\ChildReporter;
use FreeDSx\Ldap\Server\ServerRunner\Pcntl\MetricsRelay;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\Metrics\StoredMetrics;

use function mkdir;
use function rmdir;
use function unlink;

final class MetricsRelayTest extends TestCase
{
    use RequiresExtensionsTrait;

    private StoredMetricsRecorder $recorder;

    private LoggerInterface&MockObject $logger;

    private SnapshotFile $snapshotFile;

    private MetricsRollupCoordinator $rollup;

    private MetricsRelay $subject;

    protected function setUp(): void
    {
        $this->requirePcntl();

        $metrics = new StoredMetrics();
        $this->recorder = $metrics->recorder;
        $this->logger = $this->createMock(LoggerInterface::class);
        $this->snapshotFile = SnapshotFile::inTempDirectory();
        $this->rollup = $metrics->rollup();

        $this->subject = new MetricsRelay(
            $this->recorder,
            new SnapshotPublisher(
                $this->recorder,
                new FileSnapshotWriter($this->snapshotFile),
            ),
            $this->rollup,
            new EventLogger(
                $this->logger,
                EventLogPolicy::default(),
            ),
        );
    }

    public function test_a_reaped_child_has_its_last_operations_and_close_reason_counted(): void
    {
        $this->subject->sweep(
            [new ChildProcess(
                1,
                $this->reporterOfOneSearch(ConnectionObservation::IdleTimeout),
            )],
            [],
        );

        self::assertSame(
            ['search' => 1],
            $this->recorder->snapshot()->operations->counts,
        );
        self::assertSame(
            1,
            $this->recorder->snapshot()->connections->idleTimeouts,
        );
    }

    public function test_a_running_child_has_the_operations_it_reported_so_far_counted(): void
    {
        $this->subject->sweep(
            [],
            [new ChildProcess(
                1,
                $this->reporterOfOneSearch(),
            )],
        );

        self::assertSame(
            ['search' => 1],
            $this->recorder->snapshot()->operations->counts,
        );
    }

    public function test_a_failing_snapshot_is_reported_once_and_so_is_its_recovery(): void
    {
        $events = [];
        $this->logger
            ->method('log')
            ->willReturnCallback(static function (string $level, string $message, array $context) use (&$events): void {
                $events[] = $context[EventContext::EVENT];
            });
        $this->subject->prepare();
        $path = $this->snapshotFile->path();

        try {
            unlink($path);
            mkdir($path);
            $this->subject->serverStarted();
            $this->subject->connectionRejected();

            rmdir($path);
            $this->subject->serverReloaded();
            $this->subject->connectionRejected();
        } finally {
            @rmdir($path);
            $this->subject->remove();
        }

        self::assertSame(
            [
                ServerEvent::MetricsSnapshotFailed->value,
                ServerEvent::MetricsSnapshotRecovered->value,
            ],
            $events,
        );
    }

    public function test_no_child_reporter_is_opened_when_nothing_collects_operations(): void
    {
        self::assertNull((new MetricsRelay())->openChildReporter());
    }

    public function test_a_child_reporter_is_opened_when_cn_monitor_collects_operations(): void
    {
        self::assertInstanceOf(
            ChildReporter::class,
            $this->subject->openChildReporter(),
        );
    }

    private function reporterOfOneSearch(?ConnectionObservation $closedBy = null): ChildReporter
    {
        $channel = $this->rollup->openChannel();
        $child = new StoredMetrics();
        $child->recorder->record(new OperationObservation(
            OperationType::Search,
            true,
            0.1,
            ResultCode::SUCCESS,
        ));
        if ($closedBy !== null) {
            $child->recorder->record($closedBy);
        }
        $channel->send(new MetricsDeltaMessage($child->deltas->take()));

        return new ChildReporter(
            $channel,
            $this->rollup,
        );
    }
}
