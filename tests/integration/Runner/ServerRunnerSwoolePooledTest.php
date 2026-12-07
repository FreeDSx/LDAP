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

use FreeDSx\Ldap\Operation\Response\BindResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapEncoder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Throwable;

use function extension_loaded;
use function file_put_contents;
use function fwrite;
use function posix_kill;
use function shell_exec;
use function str_starts_with;
use function substr_count;
use function sys_get_temp_dir;
use function trim;
use function uniqid;
use function unlink;
use function usleep;

use const SIGTERM;

/**
 * Runs the shared runner suite against the pooled Swoole runner.
 */
final class ServerRunnerSwoolePooledTest extends ServerRunnerTestCase
{
    use RequiresExtensionsTrait;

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
                'allow-anonymous',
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
                'allow-anonymous',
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
                'allow-anonymous-except:' . $second,
            );
            posix_kill(
                $first,
                SIGHUP,
            );
            $this->waitForServerOutput(ServerEvent::ReloadFellBehind->messageTemplate());
            // A retired worker's listener stays open until its accept wait ends, refusing what reaches it meanwhile.
            usleep(500_000);

            for ($i = 0; $i < 20; $i++) {
                self::assertTrue($this->bindsAnonymously());
            }

            file_put_contents(
                $flagFile,
                'allow-anonymous',
            );
            posix_kill(
                $first,
                SIGHUP,
            );
            $this->waitForServerOutput('server starting...');

            self::assertTrue($this->bindsAnonymously());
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
                ServerEvent::ReloadFellBehind->messageTemplate(),
                $output,
            );
            self::assertTrue($this->bindsUser($this->buildClient('tcp')));
            self::assertFalse($this->bindsAnonymously());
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
                'allow-anonymous',
            );
            $this->reloadPool('Server configuration reloaded');

            file_put_contents(
                $flagFile,
                'invalid',
            );
            $this->signalEachWorker(
                SIGKILL,
                'accepting no connections until a reload succeeds',
            );

            self::assertFalse($this->bindsUser($this->buildClient('tcp')));

            file_put_contents(
                $flagFile,
                'allow-anonymous',
            );
            $this->reloadPool('server starting...');

            $response = $this->buildClient('tcp')
                ->send(Operations::bindAnonymously())
                ?->getResponse();

            self::assertInstanceOf(
                BindResponse::class,
                $response,
            );
            self::assertSame(
                ResultCode::SUCCESS,
                $response->getResultCode(),
            );
        } finally {
            @unlink($flagFile);
        }
    }

    protected function reloadServer(): void
    {
        $this->reloadPool('Server configuration reloaded');
    }

    protected static function runnerArgs(): array
    {
        return [
            '--runner=swoole',
            '--workers=2',
        ];
    }

    protected static function isRunnerAvailable(): bool
    {
        return extension_loaded('swoole');
    }

    private function bindsAnonymously(): bool
    {
        try {
            $this->buildClient('tcp')->sendAndReceive(Operations::bindAnonymously());
        } catch (Throwable) {
            return false;
        }

        return true;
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
