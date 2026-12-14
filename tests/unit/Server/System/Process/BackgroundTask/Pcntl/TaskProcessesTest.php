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

use FreeDSx\Ldap\Exception\ForkFailedException;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsDelta;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\TaskProcesses;
use FreeDSx\Ldap\Server\System\Process\Child\ChildProcess;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\Metrics\StoredMetrics;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\Child\FailingChildForker;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\Child\ScriptedChildReporters;

final class TaskProcessesTest extends TestCase
{
    use RequiresExtensionsTrait;

    private ScriptedChildReporters $reporters;

    private TaskProcesses $subject;

    protected function setUp(): void
    {
        $this->requirePcntl();
        $this->requirePosix();

        $this->reporters = new ScriptedChildReporters(
            (new StoredMetrics())->rollup(),
            new MetricsDelta(),
        );
        $this->subject = new TaskProcesses(
            childForker: new FailingChildForker(1),
            reporters: $this->reporters,
        );
    }

    public function test_a_task_that_cannot_be_forked_closes_the_reporter_it_opened(): void
    {
        try {
            $this->subject->start(
                'replica-sync',
                static function (): void {},
                static function (ChildProcess $child): void {},
            );
            self::fail('The failed fork was not reported.');
        } catch (ForkFailedException) {
            self::assertTrue($this->reporters->areAllClosed());
        }
    }
}
