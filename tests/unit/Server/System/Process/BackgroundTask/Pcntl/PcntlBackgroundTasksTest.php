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
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\PcntlBackgroundTasks;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\PeriodicTaskRunner;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\TaskProcesses;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\PeriodicTask;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\Child\ScriptedChildReporters;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\Child\UnforkedChildForker;

final class PcntlBackgroundTasksTest extends TestCase
{
    use RequiresExtensionsTrait;

    private ScriptedChildReporters $reporters;

    private PcntlBackgroundTasks $subject;

    protected function setUp(): void
    {
        $this->requirePcntl();
        $this->requirePosix();

        $this->reporters = new ScriptedChildReporters(
            new MetricsRollupCoordinator(new InMemoryMetricsRecorder()),
            new MetricsDelta(journal: new JournalMetrics(pruneSuccesses: 1)),
        );
        $processes = new TaskProcesses(
            childForker: new UnforkedChildForker(),
            reporters: $this->reporters,
        );
        $this->subject = new PcntlBackgroundTasks(
            $processes,
            new PeriodicTaskRunner(
                $processes,
                [new PeriodicTask(
                    'journal-retention',
                    0.0,
                    static function (): void {},
                )],
            ),
            new LongLivedTaskRunner(
                $processes,
                [new LongLivedTask(
                    'replica-sync',
                    static function (): void {},
                )],
                new EventLogger(null),
            ),
        );
    }

    public function test_a_fork_closes_its_copies_of_every_task_childs_channel(): void
    {
        $this->subject->tick();
        $this->subject->start();

        $this->subject->releaseInherited();

        self::assertTrue($this->reporters->areAllClosed());
    }
}
