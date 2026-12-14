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

use FreeDSx\Ldap\Server\Metrics\Observation\JournalObservation;
use FreeDSx\Ldap\Server\Metrics\Recorder\MetricKey;
use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsDelta;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\PeriodicTaskRunner;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\TaskProcesses;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\PeriodicTask;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\Metrics\StoredMetrics;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\Child\ScriptedChildReporters;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\Child\UnforkedChildForker;

final class PeriodicTaskRunnerTest extends TestCase
{
    use RequiresExtensionsTrait;

    private StoredMetricsRecorder $recorder;

    private PeriodicTaskRunner $subject;

    protected function setUp(): void
    {
        $this->requirePcntl();
        $this->requirePosix();

        $metrics = new StoredMetrics();
        $this->recorder = $metrics->recorder;
        $this->subject = new PeriodicTaskRunner(
            new TaskProcesses(
                childForker: new UnforkedChildForker(),
                reporters: new ScriptedChildReporters(
                    $metrics->rollup(),
                    new MetricsDelta([MetricKey::journal(JournalObservation::PruneSucceeded) => 1]),
                ),
            ),
            [new PeriodicTask(
                'journal-retention',
                0.0,
                static function (): void {},
            )],
        );
    }

    public function test_a_periodic_tasks_journal_prunes_are_counted_once_its_child_is_reaped(): void
    {
        $this->subject->tick();
        $beforeReaping = $this->recorder->snapshot()->journal->pruneSuccesses;
        $this->subject->tick();

        self::assertSame(
            0,
            $beforeReaping,
        );
        self::assertSame(
            1,
            $this->recorder->snapshot()->journal->pruneSuccesses,
        );
    }
}
