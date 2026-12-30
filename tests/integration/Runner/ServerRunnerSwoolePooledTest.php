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
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\SwooleRunnerTrait;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\Command\ServerLauncher;
use Tests\Support\FreeDSx\Ldap\Server\FlagFile;

use function count;
use function microtime;
use function posix_kill;
use function substr_count;
use function usleep;

use const SIGHUP;
use const SIGKILL;
use const SIGTERM;

/**
 * Runs the shared runner suite against the pooled Swoole runner.
 */
final class ServerRunnerSwoolePooledTest extends ServerRunnerPooledTestCase
{
    use RequiresExtensionsTrait;
    use SwooleRunnerTrait;

    public function testEachProcessRunsUnderAnEvenShareOfTheServerMemoryLimit(): void
    {
        $output = $this->createServerProcess(
            'tcp',
            [
                '--log',
                '--server-memory-limit=360000000',
            ],
        );
        $this->authenticateUser();

        self::assertStringContainsString(
            "reason='memory_below_minimum' memory_limit=120000000",
            $output,
        );
    }

    public function testAPoolRunningAPeriodicTaskStopsEveryWorkerCleanly(): void
    {
        $this->createServerProcess(
            'tcp',
            ['--log', '--journal-retention=100'],
        );

        $this->sendServerSignal(SIGTERM);
        $output = $this->waitForServerExit(10.0);

        self::assertStringNotContainsString(
            'API must be called in the coroutine',
            $output,
        );
        self::assertSame(
            2,
            substr_count(
                $output,
                ServerEvent::ShutdownCompleted->messageTemplate(),
            ),
        );
    }

    public function testASignalToOneWorkerReloadsEveryWorker(): void
    {
        $this->requirePosix();
        $flagFile = FlagFile::create();
        $this->createServerProcess(
            'tcp',
            ['--log', '--reload-flag-file=' . $flagFile->path],
        );

        try {
            $flagFile->write('reloaded');
            posix_kill(
                $this->serverChildPids()[0],
                SIGHUP,
            );

            self::assertSame(
                2,
                substr_count(
                    $this->waitForServerOutputCount(
                        'Server configuration reloaded',
                        2,
                    ),
                    'Server configuration reloaded',
                ),
            );
        } finally {
            $flagFile->remove();
        }
    }

    public function testSignalsReachingEachWorkerAMomentApartReloadEachWorkerOnce(): void
    {
        $this->requirePosix();
        $flagFile = FlagFile::create();
        $this->createServerProcess(
            'tcp',
            ['--log', '--reload-flag-file=' . $flagFile->path],
        );

        try {
            $flagFile->write('reloaded');
            foreach ($this->serverChildPids() as $pid) {
                posix_kill(
                    $pid,
                    SIGHUP,
                );
                usleep(20_000);
            }
            $output = $this->waitForServerOutputCount(
                'Server configuration reloaded',
                2,
            );
            // Longer than a worker's poll for new rounds, so a second round would have been followed by now.
            usleep(1_500_000);
            $this->sendServerSignal(SIGTERM);
            $output .= $this->waitForServerExit(10.0);

            self::assertSame(
                2,
                substr_count(
                    $output,
                    'Server configuration reloaded',
                ),
            );
        } finally {
            $flagFile->remove();
        }
    }

    public function testAPoolWhoseMasterWasSentAReloadSignalStillExitsCleanly(): void
    {
        $this->createServerProcess('tcp');

        $this->sendServerSignal(SIGHUP);
        $this->sendServerSignal(SIGTERM);
        $this->waitForServerExit(10.0);

        self::assertSame(
            0,
            $this->serverExitCode(),
        );
    }

    public function testAPoolWaitsLongerBeforeEachRestartOfAWorkerThatCannotStart(): void
    {
        $this->requirePosix();
        $faultFile = FlagFile::absent();
        $startupOutput = $this->createServerProcess(
            'tcp',
            [
                '--log',
                '--fail-bind-when=' . $faultFile->path,
            ],
        );

        try {
            $this->keepAWorkerFromStarting(
                $faultFile,
                $startupOutput,
            );
            $this->waitForServerOutput(ServerEvent::ProcessRestartDelayed->messageTemplate());

            // Waits of 0.5, 1 and 2 s leave room for a few starts in 3 s, where no wait allowed hundreds.
            self::assertLessThan(
                8,
                $this->workerPidsSeenWithin(3.0),
            );
        } finally {
            $faultFile->remove();
        }
    }

    #[DataProvider('stopSignalTargetProvider')]
    public function testAPoolStoppedWhileAWorkerWaitsToRestartStopsAtOnceWithoutForcingIt(bool $signalsEveryProcess): void
    {
        $this->requirePosix();
        $faultFile = FlagFile::absent();
        $startupOutput = $this->createServerProcess(
            'tcp',
            [
                '--log',
                '--shutdown-timeout=2',
                '--fail-bind-when=' . $faultFile->path,
            ],
        );

        try {
            $this->keepAWorkerFromStarting(
                $faultFile,
                $startupOutput,
            );
            $this->waitForServerOutputCount(
                ServerEvent::ProcessRestartDelayed->messageTemplate(),
                2,
            );
            // The worker after the 1 s wait is then halfway through its own wait of 2 s.
            usleep(1_000_000);
            $this->signalPool(
                SIGTERM,
                $signalsEveryProcess,
            );
            $output = $this->waitForServerExit(4.0);

            self::assertSame(
                [0, 0],
                [
                    $this->serverExitCode(),
                    substr_count(
                        $output,
                        ServerEvent::ShutdownForced->messageTemplate(),
                    ),
                ],
            );
        } finally {
            $faultFile->remove();
        }
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function stopSignalTargetProvider(): iterable
    {
        yield 'the master alone'
            => [false];
        yield 'every process, as a service manager or Ctrl+C would'
            => [true];
    }

    /**
     * Signals one worker to open a reload round for all.
     */
    protected function requestServerReload(): void
    {
        $this->requirePosix();
        posix_kill(
            $this->serverChildPids()[0],
            SIGHUP,
        );
    }

    protected static function runnerArgs(): array
    {
        return [
            '--runner=swoole',
            '--workers=' . self::WORKERS,
        ];
    }

    /**
     * Creates the fault file and kills a worker, leaving each of its replacements to end abruptly as it binds.
     */
    private function keepAWorkerFromStarting(
        FlagFile $faultFile,
        string $startupOutput,
    ): void {
        // The startup wait ends once any worker serves, and a worker still binding when the fault file appears ends too.
        $unready = self::WORKERS - substr_count(
            $startupOutput,
            ServerLauncher::READY_MARKER,
        );

        if ($unready > 0) {
            $this->waitForServerOutputCount(
                ServerLauncher::READY_MARKER,
                $unready,
            );
        }
        $faultFile->write('');
        posix_kill(
            $this->serverChildPids()[0],
            SIGKILL,
        );
    }

    /**
     * How many distinct worker pids the master holds over the window, sampled every 20 ms.
     */
    private function workerPidsSeenWithin(float $seconds): int
    {
        $seen = [];
        $until = microtime(true) + $seconds;

        while (microtime(true) < $until) {
            foreach ($this->serverChildPids() as $pid) {
                $seen[$pid] = true;
            }
            usleep(20_000);
        }

        return count($seen);
    }
}
