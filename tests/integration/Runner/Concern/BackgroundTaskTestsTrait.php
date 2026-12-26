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

namespace Tests\Integration\FreeDSx\Ldap\Runner\Concern;

use FreeDSx\Ldap\Server\Logging\ServerEvent;
use Tests\Support\FreeDSx\Ldap\Server\FlagFile;

use function microtime;
use function str_contains;
use function strrpos;
use function substr;

use const SIGTERM;

trait BackgroundTaskTestsTrait
{
    public function testALongLivedTaskThatKeepsFailingIsStartedAgainAfterLongerWaitsUntilItRuns(): void
    {
        $restarted = ServerEvent::TaskRestarted->messageTemplate();
        $faultFile = FlagFile::create();
        $this->createServerProcess(
            'tcp',
            ['--log', '--crash-task-when=' . $faultFile->path],
        );
        $started = microtime(true);

        try {
            // The third failure is the second restart's, which must have seen the fault file before it goes.
            $this->waitForServerOutputCount(
                ServerEvent::TaskFailed->messageTemplate(),
                3,
            );
            $secondRestartAfter = microtime(true) - $started;
            $faultFile->remove();
            $output = $this->waitForServerOutput($restarted);
            $this->sendServerSignal(SIGTERM);
            $output .= $this->waitForServerExit(10.0);
        } finally {
            $faultFile->remove();
        }

        $afterLastRestart = substr(
            $output,
            (int) strrpos(
                $output,
                $restarted,
            ),
        );
        // Waits of 0.5 and 1 s come before the second restart, where restarting at once would take milliseconds.
        self::assertGreaterThan(
            1.0,
            $secondRestartAfter,
        );
        self::assertSame(
            [false, true],
            [
                str_contains(
                    $afterLastRestart,
                    ServerEvent::TaskFailed->messageTemplate(),
                ),
                str_contains(
                    $afterLastRestart,
                    ServerEvent::TaskStopped->messageTemplate(),
                ),
            ],
        );
    }
}
