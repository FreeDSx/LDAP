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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl;

use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Metrics\Observation\JournalObservation;
use FreeDSx\Ldap\Server\Metrics\Recorder\MetricKey;
use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsDelta;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedTask;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\LongLivedTaskRunner;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\TaskProcesses;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\Metrics\StoredMetrics;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\Child\ScriptedChildReporters;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\Child\UnforkedChildForker;

final class LongLivedTaskRunnerTest extends TestCase
{
    use RequiresExtensionsTrait;

    private StoredMetricsRecorder $recorder;

    private LongLivedTaskRunner $subject;

    protected function setUp(): void
    {
        $this->requirePcntl();
        $this->requirePosix();

        $metrics = new StoredMetrics();
        $this->recorder = $metrics->recorder;
        $this->subject = new LongLivedTaskRunner(
            new TaskProcesses(
                childForker: new UnforkedChildForker(),
                reporters: new ScriptedChildReporters(
                    $metrics->rollup(),
                    new MetricsDelta([MetricKey::journal(JournalObservation::PruneSucceeded) => 1]),
                ),
            ),
            [new LongLivedTask(
                'replica-sync',
                static function (): void {},
            )],
            new EventLogger(null),
        );
    }

    public function test_a_long_lived_tasks_last_metrics_are_counted_once_its_child_exits(): void
    {
        $this->subject->start();
        $this->subject->tick();

        self::assertSame(
            1,
            $this->recorder->snapshot()->journal->pruneSuccesses,
        );
    }
}
