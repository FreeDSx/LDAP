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

namespace Tests\Integration\FreeDSx\Ldap\Runner;

use FreeDSx\Ldap\Server\Logging\ServerEvent;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\FiberPoolRunnerTrait;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\StraySignalTestsTrait;

use function count;
use function posix_kill;
use function substr_count;

use const SIGINT;
use const SIGKILL;
use const SIGSTOP;
use const SIGTERM;

/**
 * Runs the shared runner suite against several workers of the Fiber runner.
 */
final class ServerRunnerFiberPooledTest extends ServerRunnerPooledTestCase
{
    use FiberPoolRunnerTrait;
    use StraySignalTestsTrait;

    public function testTheProcessesAreNamedAfterWhatTheyDo(): void
    {
        $expected = [
            'freedsx: main [ldap-server.php]',
            'freedsx: worker 0',
            'freedsx: worker 1',
        ];

        self::assertSame(
            $expected,
            $this->waitForProcessNames($expected),
        );
    }

    public function testTheConnectionsOfKilledWorkersNoLongerCountOnceOthersReplaceThem(): void
    {
        $this->createServerProcess(
            'tcp',
            ['--log', '--max-connections=2'],
        );
        $holders = $this->openRawClients(2);
        $this->waitForServerOutputCount(
            ServerEvent::ClientConnected->messageTemplate(),
            2,
        );
        $isServedWhileFull = $this->bindsUser($this->buildClient('tcp'));

        $this->signalEachWorker(
            SIGKILL,
            "reason='killed' signal=9",
        );
        $isServedAfterwards = $this->bindsUser($this->buildClient('tcp'));
        $areReplaced = $this->pollUntil(fn(): bool => count($this->serverChildPids()) === self::WORKERS);
        $this->closeRawClients($holders);

        self::assertSame(
            [false, true, true],
            [$isServedWhileFull, $isServedAfterwards, $areReplaced],
        );
    }

    public function testAStoppingServerKillsAWorkerThatNoLongerResponds(): void
    {
        $this->requirePosix();
        $this->createServerProcess(
            'tcp',
            ['--log', '--shutdown-timeout=1'],
        );
        $workers = $this->serverChildPids();
        posix_kill(
            $workers[0],
            SIGSTOP,
        );

        try {
            $this->sendServerSignal(SIGTERM);
            $output = $this->waitForServerExit(15.0);

            self::assertSame(
                [0, 1, []],
                [
                    $this->serverExitCode(),
                    substr_count(
                        $output,
                        ServerEvent::ShutdownForced->messageTemplate(),
                    ),
                    $this->stillRunning($workers),
                ],
            );
        } finally {
            posix_kill(
                $workers[0],
                SIGKILL,
            );
        }
    }

    public function testASignalToEveryProcessStopsThemWithoutReplacingOrForcingAny(): void
    {
        $this->createServerProcess(
            'tcp',
            ['--log', '--shutdown-timeout=2'],
        );

        $this->signalPool(
            SIGINT,
            signalsEveryProcess: true,
        );
        $output = $this->waitForServerExit(4.0);

        self::assertSame(
            [0, self::WORKERS, 0, 0],
            [
                $this->serverExitCode(),
                substr_count(
                    $output,
                    ServerEvent::ShutdownCompleted->messageTemplate(),
                ),
                substr_count(
                    $output,
                    ServerEvent::ProcessLost->messageTemplate(),
                ),
                substr_count(
                    $output,
                    ServerEvent::ShutdownForced->messageTemplate(),
                ),
            ],
        );
    }
}
