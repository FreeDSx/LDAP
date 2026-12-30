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
use Tests\Support\FreeDSx\Ldap\Server\Command\ServerLauncher;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\FileFlagConfigReloader;
use Tests\Support\FreeDSx\Ldap\Server\FlagFile;
use Throwable;

use function count;
use function fwrite;
use function microtime;
use function posix_kill;
use function shell_exec;
use function str_starts_with;
use function substr_count;
use function trim;
use function usleep;

use const SIGKILL;
use const SIGTERM;
use const SIGUSR1;
use const SIGUSR2;

/**
 * What every runner with several workers does with its processes.
 */
abstract class ServerRunnerPooledTestCase extends ServerRunnerLimitsTestCase
{
    protected const WORKERS = 2;

    public function testThePoolWaitsForEveryWorkerToDrainAndStop(): void
    {
        $this->createServerProcess(
            'tcp',
            ['--log', '--shutdown-timeout=1', '--entries=300', '--entry-padding=20000'],
        );
        $workers = $this->serverChildPids();
        $clients = $this->openStalledSearches(12);

        try {
            // Every worker the searches landed on drains to the timeout since they fill each client's socket buffer.
            usleep(500_000);
            $this->sendServerSignal(SIGTERM);
            $output = $this->waitForServerExit(20.0);

            self::assertSame(
                [],
                $this->stillRunning($workers),
            );
            self::assertSame(
                self::WORKERS,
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

    public function testAWorkerThatCannotApplyAReloadAnotherAppliedServesNothingUntilItCan(): void
    {
        $this->requirePosix();
        $flagFile = FlagFile::create();
        $this->createServerProcess(
            'tcp',
            ['--log', '--reload-flag-file=' . $flagFile->path],
        );

        try {
            $flagFile->write('reloaded-except:' . $this->serverChildPids()[1]);
            $this->requestServerReload();
            $this->waitForServerOutput(ServerEvent::ReloadNotAdopted->messageTemplate());
            // A retired worker's listener stays open until its accept wait ends, refusing what reaches it meanwhile.
            usleep(500_000);

            for ($i = 0; $i < 20; $i++) {
                self::assertTrue($this->servesTheReloadedConfiguration());
            }

            $flagFile->write('reloaded');
            $this->requestServerReload();
            $this->waitForServerOutput(ServerLauncher::READY_MARKER);

            self::assertTrue($this->servesTheReloadedConfiguration());
        } finally {
            $flagFile->remove();
        }
    }

    public function testAReloadThatFailsInEveryWorkerLeavesThemAllServing(): void
    {
        $this->requirePosix();
        $flagFile = FlagFile::create();
        $this->createServerProcess(
            'tcp',
            ['--log', '--reload-flag-file=' . $flagFile->path],
        );

        try {
            $flagFile->write('invalid');
            $this->requestServerReload();
            $output = $this->waitForServerOutputCount(
                ServerEvent::ReloadFailed->messageTemplate(),
                self::WORKERS,
            );

            self::assertStringNotContainsString(
                ServerEvent::ReloadNotAdopted->messageTemplate(),
                $output,
            );
            self::assertTrue($this->bindsUser($this->buildClient('tcp')));
            self::assertFalse($this->servesTheReloadedConfiguration());
        } finally {
            $flagFile->remove();
        }
    }

    public function testAWorkerRespawnedAfterAReloadServesNothingUntilItCanAdoptOne(): void
    {
        $this->requirePosix();
        $flagFile = FlagFile::create();
        $this->createServerProcess(
            'tcp',
            ['--log', '--reload-flag-file=' . $flagFile->path],
        );

        try {
            $flagFile->write('reloaded');
            $this->reloadServer();

            $flagFile->write('invalid');
            $this->signalEachWorker(
                SIGKILL,
                ServerEvent::ReloadNotAdopted->messageTemplate(),
            );
            $client = $this->buildClient('tcp');
            $client->getOptions()->setTimeoutRead(1);

            self::assertFalse($this->bindsUser($client));

            $flagFile->write('reloaded');
            $this->requestServerReload();
            $this->waitForServerOutputCount(
                ServerLauncher::READY_MARKER,
                self::WORKERS,
            );

            self::assertSame(
                FileFlagConfigReloader::ALT_SERVER,
                $this->advertisedAltServer(),
            );
        } finally {
            $flagFile->remove();
        }
    }

    public function testATaskThatEndsItsProcessIsStartedAgainWhileTheWorkersKeepServing(): void
    {
        $faultFile = FlagFile::absent();
        $this->createServerProcess(
            'tcp',
            ['--log', '--kill-task-process-when=' . $faultFile->path],
        );
        $client = $this->buildClient('tcp');
        self::assertTrue($this->bindsUser($client));
        $lost = $this->settledTaskProcessPids();

        try {
            $faultFile->write('');
            $output = $this->waitForServerOutput(ServerEvent::TaskFailed->messageTemplate());
            $replacement = $this->settledTaskProcessPids();
            $servesAfterTheLoss = $this->bindsUser($client);
            $workers = count($this->serverChildPids());
            $this->sendServerSignal(SIGTERM);
            $output .= $this->waitForServerExit(10.0);
        } finally {
            $faultFile->remove();
        }

        self::assertSame(
            [true, true, self::WORKERS, 1, true],
            [
                $lost !== [],
                $servesAfterTheLoss,
                $workers,
                count($replacement),
                $replacement !== $lost,
            ],
        );
        self::assertStringContainsString(
            ServerEvent::TaskRestarted->messageTemplate(),
            $output,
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

    protected function reloadServer(): void
    {
        $this->requestServerReload();
        $this->waitForServerOutputCount(
            'Server configuration reloaded',
            self::WORKERS,
        );
    }

    /**
     * Sends the signal to the pool itself, and to each worker as well when asked.
     */
    protected function signalPool(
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
     * Signals the workers one at a time, each once the output of the one before has the marker.
     */
    protected function signalEachWorker(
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
     * The pids still running, where an exited process awaiting its reap counts as gone.
     *
     * @param list<int> $pids
     * @return list<int>
     */
    protected function stillRunning(array $pids): array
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
     * Binds clients that each start a search they never read, to block the server while it writes.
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
}
