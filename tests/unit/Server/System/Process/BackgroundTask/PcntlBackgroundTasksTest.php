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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Process\BackgroundTask;

use FreeDSx\Ldap\Server\Metrics\Recorder\InMemoryMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsDelta;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsRollupCoordinator;
use FreeDSx\Ldap\Server\Metrics\Snapshot\JournalMetrics;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedTask;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\PcntlBackgroundTasks;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\PeriodicTask;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\Child\FailingChildForker;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\Child\ScriptedChildReporters;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\Child\UnforkedChildForker;

final class PcntlBackgroundTasksTest extends TestCase
{
    use RequiresExtensionsTrait;

    private InMemoryMetricsRecorder $recorder;

    private ScriptedChildReporters $reporters;

    protected function setUp(): void
    {
        $this->requirePcntl();
        $this->requirePosix();

        $this->recorder = new InMemoryMetricsRecorder();
        $this->reporters = new ScriptedChildReporters(
            new MetricsRollupCoordinator($this->recorder),
            new MetricsDelta(journal: new JournalMetrics(pruneSuccesses: 1)),
        );
    }

    public function test_a_periodic_tasks_journal_prunes_are_counted_once_its_child_is_reaped(): void
    {
        $tasks = new PcntlBackgroundTasks(
            childForker: new UnforkedChildForker(),
            periodicTasks: [new PeriodicTask(
                'journal-retention',
                0.0,
                static function (): void {},
            )],
            longLivedTasks: [],
            reporters: $this->reporters,
        );

        $tasks->tick();
        $beforeReaping = $this->recorder->snapshot()->journal->pruneSuccesses;
        $tasks->tick();

        self::assertSame(
            0,
            $beforeReaping,
        );
        self::assertSame(
            1,
            $this->recorder->snapshot()->journal->pruneSuccesses,
        );
    }

    public function test_a_long_lived_tasks_last_metrics_are_counted_once_its_child_exits(): void
    {
        $tasks = new PcntlBackgroundTasks(
            childForker: new UnforkedChildForker(),
            periodicTasks: [],
            longLivedTasks: [new LongLivedTask(
                'replica-sync',
                static function (): void {},
            )],
            reporters: $this->reporters,
        );

        $tasks->start();
        $tasks->tick();

        self::assertSame(
            1,
            $this->recorder->snapshot()->journal->pruneSuccesses,
        );
    }

    public function test_a_task_that_cannot_be_forked_closes_the_reporter_it_opened(): void
    {
        $tasks = new PcntlBackgroundTasks(
            childForker: new FailingChildForker(1),
            periodicTasks: [],
            longLivedTasks: [new LongLivedTask(
                'replica-sync',
                static function (): void {},
            )],
            reporters: $this->reporters,
        );

        $tasks->start();

        self::assertTrue($this->reporters->areAllClosed());
    }

    public function test_a_fork_closes_its_copies_of_every_task_childs_channel(): void
    {
        $tasks = new PcntlBackgroundTasks(
            childForker: new UnforkedChildForker(),
            periodicTasks: [new PeriodicTask(
                'journal-retention',
                0.0,
                static function (): void {},
            )],
            longLivedTasks: [new LongLivedTask(
                'replica-sync',
                static function (): void {},
            )],
            reporters: $this->reporters,
        );
        $tasks->tick();
        $tasks->start();

        $tasks->releaseInherited();

        self::assertTrue($this->reporters->areAllClosed());
    }
}
