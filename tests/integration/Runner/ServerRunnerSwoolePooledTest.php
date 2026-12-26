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

use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapEncoder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\Command\ServerLauncher;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\FileFlagConfigReloader;
use Throwable;

use function count;
use function extension_loaded;
use function file_put_contents;
use function fwrite;
use function microtime;
use function posix_kill;
use function shell_exec;
use function str_contains;
use function str_starts_with;
use function substr_count;
use function sys_get_temp_dir;
use function trim;
use function uniqid;
use function unlink;
use function usleep;

use const SIGTERM;
use const SIGUSR1;
use const SIGUSR2;

/**
 * Runs the shared runner suite against the pooled Swoole runner.
 */
final class ServerRunnerSwoolePooledTest extends ServerRunnerTestCase
{
    use RequiresExtensionsTrait;

    private const WORKERS = 2;

    public function setUp(): void
    {
        $this->requireSwoole();

        parent::setUp();
    }

    public function testThePoolMasterWaitsForEveryWorkerToDrainAndStop(): void
    {
        $this->createServerProcess(
            'tcp',
            ['--log', '--shutdown-timeout=4', '--entries=3000', '--entry-padding=2000'],
        );
        $workers = $this->serverChildPids();
        $clients = $this->openStalledSearches(12);

        try {
            // The searches fill each client's socket buffer, so every worker they landed on drains to the timeout.
            usleep(500_000);
            $this->sendServerSignal(SIGTERM);
            $output = $this->waitForServerExit(20.0);

            self::assertSame(
                [],
                $this->stillRunning($workers),
            );
            self::assertSame(
                2,
                substr_count(
                    $output,
                    ServerEvent::ShutdownCompleted->messageTemplate(),
                ),
            );
            self::assertSame(
                0,
                $this->serverExitCode(),
            );
        } finally {
            $this->closeRawClients($clients);
        }
    }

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
        $flagFile = $this->makeFlagFile();
        $this->createServerProcess(
            'tcp',
            ['--log', '--reload-flag-file=' . $flagFile],
        );

        try {
            file_put_contents(
                $flagFile,
                'reloaded',
            );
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
            @unlink($flagFile);
        }
    }

    public function testSignalsReachingEachWorkerAMomentApartReloadEachWorkerOnce(): void
    {
        $this->requirePosix();
        $flagFile = $this->makeFlagFile();
        $this->createServerProcess(
            'tcp',
            ['--log', '--reload-flag-file=' . $flagFile],
        );

        try {
            file_put_contents(
                $flagFile,
                'reloaded',
            );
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
            @unlink($flagFile);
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

    public function testAWorkerThatCannotApplyAReloadAnotherAppliedServesNothingUntilItCan(): void
    {
        $this->requirePosix();
        $flagFile = $this->makeFlagFile();
        $this->createServerProcess(
            'tcp',
            ['--log', '--reload-flag-file=' . $flagFile],
        );
        [$first, $second] = $this->serverChildPids();

        try {
            file_put_contents(
                $flagFile,
                'reloaded-except:' . $second,
            );
            posix_kill(
                $first,
                SIGHUP,
            );
            $this->waitForServerOutput(ServerEvent::ReloadNotAdopted->messageTemplate());
            // A retired worker's listener stays open until its accept wait ends, refusing what reaches it meanwhile.
            usleep(500_000);

            for ($i = 0; $i < 20; $i++) {
                self::assertTrue($this->servesTheReloadedConfiguration());
            }

            file_put_contents(
                $flagFile,
                'reloaded',
            );
            posix_kill(
                $first,
                SIGHUP,
            );
            $this->waitForServerOutput(ServerLauncher::READY_MARKER);

            self::assertTrue($this->servesTheReloadedConfiguration());
        } finally {
            @unlink($flagFile);
        }
    }

    public function testAReloadThatFailsInEveryWorkerLeavesThemAllServing(): void
    {
        $this->requirePosix();
        $flagFile = $this->makeFlagFile();
        $this->createServerProcess(
            'tcp',
            ['--log', '--reload-flag-file=' . $flagFile],
        );

        try {
            file_put_contents(
                $flagFile,
                'invalid',
            );
            posix_kill(
                $this->serverChildPids()[0],
                SIGHUP,
            );
            $output = $this->waitForServerOutputCount(
                ServerEvent::ReloadFailed->messageTemplate(),
                2,
            );

            self::assertStringNotContainsString(
                ServerEvent::ReloadNotAdopted->messageTemplate(),
                $output,
            );
            self::assertTrue($this->bindsUser($this->buildClient('tcp')));
            self::assertFalse($this->servesTheReloadedConfiguration());
        } finally {
            @unlink($flagFile);
        }
    }

    public function testAWorkerRespawnedAfterAReloadServesNothingUntilItCanAdoptOne(): void
    {
        $this->requirePosix();
        $flagFile = sys_get_temp_dir() . '/freedsx_pool_reload_' . uniqid('', true);
        file_put_contents(
            $flagFile,
            '',
        );
        $this->createServerProcess(
            'tcp',
            ['--log', '--reload-flag-file=' . $flagFile],
        );

        try {
            file_put_contents(
                $flagFile,
                'reloaded',
            );
            $this->reloadPool('Server configuration reloaded');

            file_put_contents(
                $flagFile,
                'invalid',
            );
            $this->signalEachWorker(
                SIGKILL,
                ServerEvent::ReloadNotAdopted->messageTemplate(),
            );

            self::assertFalse($this->bindsUser($this->buildClient('tcp')));

            file_put_contents(
                $flagFile,
                'reloaded',
            );
            $this->reloadPool(ServerLauncher::READY_MARKER);

            self::assertSame(
                FileFlagConfigReloader::ALT_SERVER,
                $this->advertisedAltServer(),
            );
        } finally {
            @unlink($flagFile);
        }
    }

    public function testAPoolWaitsLongerBeforeEachRestartOfAWorkerThatCannotStart(): void
    {
        $this->requirePosix();
        $faultFile = $this->bindFaultFile();
        $startupOutput = $this->createServerProcess(
            'tcp',
            [
                '--log',
                '--fail-bind-when=' . $faultFile,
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
            @unlink($faultFile);
        }
    }

    #[DataProvider('stopSignalTargetProvider')]
    public function testAPoolStoppedWhileAWorkerWaitsToRestartStopsAtOnceWithoutForcingIt(bool $signalsEveryProcess): void
    {
        $this->requirePosix();
        $faultFile = $this->bindFaultFile();
        $startupOutput = $this->createServerProcess(
            'tcp',
            [
                '--log',
                '--shutdown-timeout=2',
                '--fail-bind-when=' . $faultFile,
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
            @unlink($faultFile);
        }
    }

    public function testATaskThatEndsItsProcessIsStartedAgainWhileTheWorkersKeepServing(): void
    {
        $faultFile = sys_get_temp_dir() . '/freedsx_task_process_' . uniqid(
            '',
            true,
        );
        $this->createServerProcess(
            'tcp',
            ['--log', '--kill-task-process-when=' . $faultFile],
        );
        $client = $this->buildClient('tcp');
        self::assertTrue($this->bindsUser($client));
        $lost = $this->settledTaskProcessPids();

        try {
            file_put_contents(
                $faultFile,
                '',
            );
            $output = $this->waitForServerOutput(ServerEvent::TaskFailed->messageTemplate());
            $replacement = $this->settledTaskProcessPids();
            $servesAfterTheLoss = $this->bindsUser($client);
            $workers = count($this->serverChildPids());
            $this->sendServerSignal(SIGTERM);
            $output .= $this->waitForServerExit(10.0);
        } finally {
            @unlink($faultFile);
        }

        self::assertSame(
            [true, true, self::WORKERS, 1, true, true],
            [
                $lost !== [],
                $servesAfterTheLoss,
                $workers,
                count($replacement),
                $replacement !== $lost,
                str_contains(
                    $output,
                    ServerEvent::TaskRestarted->messageTemplate(),
                ),
            ],
        );
    }

    public function testUserSignalsSentToTheTaskProcessLeaveItRunning(): void
    {
        $this->requirePosix();
        $this->createServerProcess('tcp');
        $before = $this->settledTaskProcessPids();

        foreach ($before as $pid) {
            posix_kill(
                $pid,
                SIGUSR1,
            );
            posix_kill(
                $pid,
                SIGUSR2,
            );
        }

        self::assertSame(
            [1, $before],
            [
                count($before),
                $this->settledTaskProcessPids(),
            ],
        );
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

    protected function reloadServer(): void
    {
        $this->reloadPool('Server configuration reloaded');
    }

    protected static function runnerArgs(): array
    {
        return [
            '--runner=swoole',
            '--workers=' . self::WORKERS,
        ];
    }

    protected static function isRunnerAvailable(): bool
    {
        return extension_loaded('swoole');
    }

    /**
     * The task process once it has kept its pid for a second, as the pool may still be replacing it.
     *
     * @return list<int>
     */
    private function settledTaskProcessPids(): array
    {
        $deadline = microtime(true) + 10.0;
        $pids = $this->taskProcessPids();
        while (microtime(true) < $deadline) {
            usleep(1_000_000);
            $current = $this->taskProcessPids();
            if ($current !== [] && $current === $pids) {
                return $current;
            }

            $pids = $current;
        }

        return $pids;
    }

    private function servesTheReloadedConfiguration(): bool
    {
        try {
            return $this->advertisedAltServer() === FileFlagConfigReloader::ALT_SERVER;
        } catch (Throwable) {
            return false;
        }
    }

    /**
     * Signals one worker, which opens a reload round every worker follows, and waits for each to write the marker.
     */
    private function reloadPool(string $marker): void
    {
        posix_kill(
            $this->serverChildPids()[0],
            SIGHUP,
        );
        $this->waitForServerOutputCount(
            $marker,
            2,
        );
    }

    private function signalEachWorker(
        int $signal,
        string $marker,
    ): void {
        foreach ($this->serverChildPids() as $pid) {
            posix_kill(
                $pid,
                $signal,
            );
            $this->waitForServerOutput($marker);
        }
    }

    /**
     * Binds each client and starts a search for every entry it never reads, so the server blocks writing the results.
     *
     * @return list<resource>
     */
    private function openStalledSearches(int $count): array
    {
        $clients = $this->openRawClients($count);
        $encoder = new LdapEncoder();
        foreach ($clients as $client) {
            fwrite(
                $client,
                $encoder->encode((new LdapMessageRequest(
                    1,
                    Operations::bind(
                        'cn=user,dc=foo,dc=bar',
                        '12345',
                    ),
                ))->toAsn1()) . $encoder->encode((new LdapMessageRequest(
                    2,
                    Operations::search(Filters::present('objectClass'))
                        ->base('dc=foo,dc=bar')
                        ->useSubtreeScope(),
                ))->toAsn1()),
            );
        }

        return $clients;
    }

    private function bindFaultFile(): string
    {
        return sys_get_temp_dir() . '/freedsx_pool_bind_' . uniqid(
            '',
            true,
        );
    }

    /**
     * Sends the signal to the master, and to each worker as well when asked.
     */
    private function signalPool(
        int $signal,
        bool $signalsEveryProcess,
    ): void {
        $workers = $signalsEveryProcess
            ? $this->serverChildPids()
            : [];
        $this->sendServerSignal($signal);

        foreach ($workers as $pid) {
            posix_kill(
                $pid,
                $signal,
            );
        }
    }

    /**
     * Creates the fault file and kills a worker, leaving each of its replacements to end abruptly as it binds.
     */
    private function keepAWorkerFromStarting(
        string $faultFile,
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
        file_put_contents(
            $faultFile,
            '',
        );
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

    /**
     * The pids still running, where an exited process awaiting its reap counts as gone.
     *
     * @param list<int> $pids
     * @return list<int>
     */
    private function stillRunning(array $pids): array
    {
        $running = [];
        foreach ($pids as $pid) {
            $state = trim((string) shell_exec('ps -o stat= -p ' . $pid));
            if ($state !== '' && !str_starts_with($state, 'Z')) {
                $running[] = $pid;
            }
        }

        return $running;
    }
}
