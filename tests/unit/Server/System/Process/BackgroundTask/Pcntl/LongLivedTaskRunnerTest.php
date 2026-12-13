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
use FreeDSx\Ldap\Server\Metrics\Recorder\InMemoryMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsDelta;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsRollupCoordinator;
use FreeDSx\Ldap\Server\Metrics\Snapshot\JournalMetrics;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedTask;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\LongLivedTaskRunner;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\TaskProcesses;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\Child\ScriptedChildReporters;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\Child\UnforkedChildForker;

final class LongLivedTaskRunnerTest extends TestCase
{
    use RequiresExtensionsTrait;

    private InMemoryMetricsRecorder $recorder;

    private LongLivedTaskRunner $subject;

    protected function setUp(): void
    {
        $this->requirePcntl();
        $this->requirePosix();

        $this->recorder = new InMemoryMetricsRecorder();
        $this->subject = new LongLivedTaskRunner(
            new TaskProcesses(
                childForker: new UnforkedChildForker(),
                reporters: new ScriptedChildReporters(
                    new MetricsRollupCoordinator($this->recorder),
                    new MetricsDelta(journal: new JournalMetrics(pruneSuccesses: 1)),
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
