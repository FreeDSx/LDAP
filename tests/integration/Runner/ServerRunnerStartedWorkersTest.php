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
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\KilledWorkersTestsTrait;
use Tests\Support\FreeDSx\Ldap\Server\Command\ServerLauncher;
use Tests\Support\FreeDSx\Ldap\Server\System\OperatingSystem;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\WindowsProcesses;

use function array_filter;
use function extension_loaded;
use function substr_count;

/**
 * Runs a server on Windows with workers that are new processes rather than forks of it.
 */
final class ServerRunnerStartedWorkersTest extends ServerRunnerTestCase
{
    use KilledWorkersTestsTrait;

    private const WORKERS = 2;

    public static function setUpBeforeClass(): void
    {
        // Each test starts a server of its own.
    }

    public function testEveryWorkerServesReloadsAndStopsWithTheObjectsOfTheSetupFile(): void
    {
        $output = $this->createServerProcess(
            'tcp',
            ['--log', '--monitor'],
        );
        $clients = [];
        for ($i = 0; $i < 6; $i++) {
            $client = $this->buildClient('tcp');
            $client->startTls();
            self::assertTrue($this->bindsUser($client));
            $clients[] = $client;
        }
        $this->authenticateAdmin();
        $everyClient = [
            'serverWorkers' => ['2'],
            'connectionsActive' => ['7'],
        ];
        $monitored = self::pollFor(
            fn(): array => $this->ldapClient()
                ->readOrFail(
                    'cn=monitor',
                    ['serverWorkers', 'connectionsActive'],
                )
                ->toArray(),
            static fn(array $values): bool => $values === $everyClient,
            timeoutSeconds: 5.0,
        );

        $this->requestServerReload();
        $output .= $this->waitForServerOutputCount(
            'Server configuration reloaded',
            self::WORKERS,
        );
        $identity = $clients[0]->whoami();
        $this->requestServerShutdown();
        $output .= $this->waitForServerExit(10.0);

        self::assertSame(
            $everyClient,
            $monitored,
        );
        self::assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $identity,
        );
        self::assertSame(
            [0, self::WORKERS, self::WORKERS, 0],
            [
                $this->serverExitCode(),
                substr_count(
                    $output,
                    ServerLauncher::READY_MARKER,
                ),
                substr_count(
                    $output,
                    ServerEvent::ShutdownCompleted->messageTemplate(),
                ),
                substr_count(
                    $output,
                    ServerEvent::ProcessLost->messageTemplate(),
                ),
            ],
        );
    }

    public function testWorkersWithoutTheirPoolEndAndLeaveThePortToTheNextServer(): void
    {
        $this->createServerProcess('tcp');
        $processes = $this->serverChildPids();

        WindowsProcesses::kill($this->mainPid());
        $haveEnded = $this->pollUntil(
            static fn(): bool => array_filter(
                $processes,
                WindowsProcesses::isRunning(...),
            ) === [],
            timeoutSeconds: 10.0,
        );
        $this->createServerProcess('tcp');

        self::assertNotSame(
            [],
            $processes,
        );
        self::assertTrue($haveEnded);
        self::assertTrue($this->bindsUser($this->ldapClient()));
    }

    protected static function runnerArgs(): array
    {
        return [
            '--runner=fiber',
            '--workers=' . self::WORKERS,
        ];
    }

    protected static function isRunnerAvailable(): bool
    {
        return OperatingSystem::isWindows()
            && extension_loaded('sockets');
    }

    protected function serverChildPids(): array
    {
        return WindowsProcesses::startedBy($this->mainPid());
    }

    protected function killEachWorker(): void
    {
        foreach ($this->serverChildPids() as $pid) {
            WindowsProcesses::kill($pid);
            $this->waitForServerOutput(ServerEvent::ProcessLost->messageTemplate());
        }
    }

    /**
     * Windows starts the server below a shell.
     */
    private function mainPid(): int
    {
        return WindowsProcesses::startedBy($this->serverPid())[0]
            ?? self::fail('The server is not running.');
    }
}
