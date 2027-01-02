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

namespace Tests\Integration\FreeDSx\Ldap;

use Exception;
use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\LdapClient;
use RuntimeException;
use Symfony\Component\Process\Process;
use Tests\Integration\FreeDSx\Ldap\Concern\PollingTrait;
use Tests\Support\FreeDSx\Ldap\RequiresOperatingSystemTrait;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\ServerLauncher;
use Tests\Support\FreeDSx\Ldap\Server\Command\TlsMode;
use Tests\Support\FreeDSx\Ldap\Server\System\OperatingSystem;
use Tests\Support\FreeDSx\Ldap\TestCertificate;
use Tests\Support\FreeDSx\Ldap\TestWorker;

class ServerTestCase extends LdapTestCase
{
    use PollingTrait;
    use RequiresOperatingSystemTrait;

    private const SERVER_MAX_WAIT_SECONDS = 30;

    private const SERVER_POLL_INTERVAL_US = 15_000; // 15ms

    /**
     * Caps the SIGTERM grace period so a lingering client connection can't stall teardown for Symfony's default 10s.
     */
    private const SERVER_STOP_TIMEOUT_SECONDS = 0.5;

    /**
     * Shared server process — started once per test class via setUpBeforeClass.
     */
    private static ?Process $sharedProcess = null;

    /**
     * Stored so the shared server can be restarted after a test that stops it.
     */
    private static string $sharedMode = 'ldap-server';

    private static string $sharedTransport = 'tcp';

    /**
     * @var list<string>
     */
    private static array $sharedExtraArgs = [];

    /**
     * Per-test client — a fresh connection to the shared server for each test.
     */
    private ?LdapClient $client = null;

    /**
     * Set when a test spins up its own server (paging, ssl, unix).
     */
    private ?Process $overrideProcess = null;

    /**
     * Set when stopServer() halts the shared process so tearDown can restore it.
     */
    private bool $needsSharedRestart = false;

    private string $serverMode = 'ldap-server';

    public function setUp(): void
    {
        parent::setUp();

        if (!static::isRunnerAvailable()) {
            self::markTestSkipped('The runner this test serves with cannot run here.');
        }

        if (self::$sharedProcess !== null) {
            // Clear any leftover output from the previous test before creating
            // the client so waitForServerOutput() never sees stale markers.
            self::$sharedProcess->clearOutput();
            $this->client = $this->buildClient(
                self::$sharedTransport,
                self::servesLdaps(self::$sharedExtraArgs),
            );
        }
    }

    public function tearDown(): void
    {
        // Ahead of the parent, which closes the socket. Unbinding afterwards would only reconnect to send it.
        try {
            $this->client?->unbind();
        } catch (\Throwable) {
            // Server may have already closed; ignore unbind failures during teardown.
        }
        $this->client = null;

        parent::tearDown();

        if ($this->overrideProcess !== null) {
            self::stopProcessTree($this->overrideProcess);
            $this->overrideProcess = null;
        }

        if ($this->needsSharedRestart) {
            self::launchSharedProcess(
                self::$sharedMode,
                self::$sharedTransport,
                self::$sharedExtraArgs,
            );
            $this->needsSharedRestart = false;
        }
    }

    /**
     * Whether the runner of this suite can run here.
     */
    protected static function isRunnerAvailable(): bool
    {
        return !OperatingSystem::isWindows()
            || extension_loaded('sockets');
    }

    /**
     * Shared-server lifecycle — called from setUpBeforeClass / tearDownAfterClass
     *
     * @param list<string> $extraArgs
     */
    protected static function initSharedServer(
        string $mode,
        string $transport,
        array $extraArgs = [],
    ): void {
        if (!static::isRunnerAvailable()) {
            return;
        }

        self::$sharedMode = $mode;
        self::$sharedTransport = $transport;
        self::$sharedExtraArgs = $extraArgs;

        self::launchSharedProcess($mode, $transport, $extraArgs);
    }

    protected static function tearDownSharedServer(): void
    {
        if (self::$sharedProcess !== null) {
            self::stopProcessTree(self::$sharedProcess);
            self::$sharedProcess = null;
        }
    }

    /**
     * Per-test server override. For tests that require a different config.
     *
     * Anything already listening is stopped first, since only one server can hold the port.
     *
     * @param list<string> $extraArgs
     * @param int|null $openFileLimit the number of files the server may hold open, or null to leave it as inherited.
     * @param list<string> $phpArgs
     * @return string what the server wrote while starting
     */
    protected function createServerProcess(
        string $transport,
        array $extraArgs = [],
        ?int $openFileLimit = null,
        array $phpArgs = [],
    ): string {
        $this->stopServer();

        $processArgs = [
            'php',
            '-dpcov.enabled=0',
            ...$phpArgs,
            $this->serverScript(),
            '--transport=' . $transport,
            ...$extraArgs,
        ];
        if ($openFileLimit !== null) {
            $this->requireUnix('Only a unix shell can lower the open file limit.');
            $processArgs = [
                'sh',
                '-c',
                'ulimit -n ' . $openFileLimit . ' && exec "$@"',
                'sh',
                ...$processArgs,
            ];
        }

        $process = self::startProcess($processArgs);
        $output = self::waitUntilReady(
            $process,
            $this->serverStartupSeconds(),
        );

        $this->overrideProcess = $process;
        $this->client = $this->buildClient(
            $transport,
            self::servesLdaps($extraArgs),
        );

        return $output;
    }

    /**
     * The script a per-test server of this suite runs.
     */
    protected function serverScript(): string
    {
        return __DIR__ . '/../bin/' . $this->serverMode . '.php';
    }

    /**
     * How long a per-test server may take to start, raised by a suite that seeds enough entries to start slowly.
     */
    protected function serverStartupSeconds(): int
    {
        return self::SERVER_MAX_WAIT_SECONDS;
    }

    protected function stopServer(): void
    {
        try {
            $this->client?->unbind();
        } catch (\Throwable) {
            // Connection may already be closed; ignore unbind failures.
        }
        $this->client = null;

        if ($this->overrideProcess !== null) {
            self::stopProcessTree($this->overrideProcess);
            $this->overrideProcess = null;
        } elseif (self::$sharedProcess !== null) {
            self::stopProcessTree(self::$sharedProcess);
            self::$sharedProcess = null;
            $this->needsSharedRestart = true;
        }
    }

    /**
     * Connects without binding, leaving each connection for the server to accept and hold.
     *
     * @return list<resource>
     */
    protected function openRawClients(int $count): array
    {
        $clients = [];
        for ($i = 0; $i < $count; $i++) {
            $client = @stream_socket_client(
                'tcp://127.0.0.1:' . TestWorker::port(),
                $errorNumber,
                $errorMessage,
                0.1,
            );
            if ($client !== false) {
                $clients[] = $client;
            }
        }

        return $clients;
    }

    /**
     * @param list<resource> $clients
     */
    protected function closeRawClients(array $clients): void
    {
        foreach ($clients as $client) {
            fclose($client);
        }
    }

    protected function waitForServerOutput(string $marker): string
    {
        $process = $this->overrideProcess ?? self::$sharedProcess
            ?? throw new RuntimeException('No server process is running.');

        return self::waitForProcess(
            $process,
            $marker,
        );
    }

    /**
     * Waits until the server has written the marker the given number of times since the last read.
     */
    protected function waitForServerOutputCount(
        string $marker,
        int $count,
    ): string {
        $output = '';
        $seen = 0;
        while ($seen < $count) {
            $output .= $this->waitForServerOutput($marker);
            $seen = substr_count(
                $output,
                $marker,
            );
        }

        return $output;
    }

    protected function serverExitCode(): ?int
    {
        $process = $this->overrideProcess ?? self::$sharedProcess
            ?? throw new RuntimeException('No server process is running.');

        return $process->getExitCode();
    }

    /**
     * Waits for the server to exit, returning everything it wrote since the last read, error output included.
     */
    protected function waitForServerExit(float $maxWaitSeconds): string
    {
        $process = $this->overrideProcess ?? self::$sharedProcess
            ?? throw new RuntimeException('No server process is running.');
        $deadline = microtime(true) + $maxWaitSeconds;

        while ($process->isRunning() && microtime(true) < $deadline) {
            usleep(self::SERVER_POLL_INTERVAL_US);
        }

        return $process->getOutput() . $process->getErrorOutput();
    }

    /**
     * Asks the server to reload the way its operating system does.
     */
    protected function requestServerReload(): void
    {
        OperatingSystem::isWindows()
            ? $this->sendServerConsoleEvent(PHP_WINDOWS_EVENT_CTRL_BREAK)
            : $this->sendServerSignal(SIGHUP);
    }

    /**
     * Asks the server to stop the way its operating system does.
     */
    protected function requestServerShutdown(): void
    {
        OperatingSystem::isWindows()
            ? $this->sendServerConsoleEvent(PHP_WINDOWS_EVENT_CTRL_C)
            : $this->sendServerSignal(SIGTERM);
    }

    protected function sendServerSignal(int $signal): void
    {
        $this->requirePosix();
        posix_kill(
            $this->serverPid(),
            $signal,
        );
    }

    protected function serverPid(): int
    {
        $process = $this->overrideProcess ?? self::$sharedProcess
            ?? throw new RuntimeException('No server process is running.');

        return $process->getPid() ?? throw new RuntimeException('The server process has no PID.');
    }

    protected function isServerRunning(): bool
    {
        $process = $this->overrideProcess ?? self::$sharedProcess;

        return $process?->isRunning() ?? false;
    }

    /**
     * Binds as an ordinary identity with no administrative rights.
     */
    protected function authenticateUser(): void
    {
        $this->ldapClient()->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );
    }

    /**
     * Binds as an identity the harness configures as an administrator, for tests that write.
     */
    protected function authenticateAdmin(): void
    {
        $this->ldapClient()->bind(
            'cn=admin,dc=foo,dc=bar',
            '12345',
        );
    }

    /**
     * Runs the callable bound as an administrator, then binds back as the standard user the test queries as.
     *
     * @template T
     *
     * @param callable(LdapClient): T $write
     *
     * @return T
     */
    protected function asAdmin(callable $write): mixed
    {
        $this->authenticateAdmin();

        try {
            return $write($this->ldapClient());
        } finally {
            $this->authenticateUser();
        }
    }

    /**
     * Runs the callable on a connection of its own bound as the manager, leaving the test's connection as it is.
     *
     * @template T
     *
     * @param callable(LdapClient): T $work
     *
     * @return T
     */
    protected function asManager(
        callable $work,
        bool $startTls = false,
    ): mixed {
        $manager = $this->buildClient('tcp');

        if ($startTls) {
            $manager->startTls();
        }
        $manager->bind(
            AuthOptionGroup::MANAGER_DN,
            AuthOptionGroup::MANAGER_PASSWORD,
        );

        try {
            return $work($manager);
        } finally {
            $manager->unbind();
        }
    }

    protected function setServerMode(string $mode): void
    {
        $this->serverMode = $mode;
    }

    /**
     * The Root DSE altServer a new connection reads, advertised once a reload from the flag file is adopted.
     */
    protected function advertisedAltServer(): ?string
    {
        $client = $this->buildClient('tcp');

        try {
            return $client->read(
                '',
                ['altServer'],
            )
                ?->get('altServer')
                ?->firstValue();
        } finally {
            $client->close();
        }
    }

    protected function ldapClient(): LdapClient
    {
        return $this->client ?? throw new RuntimeException('The test LDAP client is not set.');
    }

    protected function buildClient(
        string $transport,
        bool $useSsl = false,
    ): LdapClient {
        $servers = '127.0.0.1';

        if ($transport === 'unix') {
            $servers = TestWorker::path('ldap.socket');
        }

        return $this->getClient(
            (new ClientOptions())
                ->setPort(TestWorker::port())
                ->setTransport($transport)
                ->setServers((array) $servers)
                ->setSslValidateCert(false)
                ->setUseSsl($useSsl),
        );
    }

    protected function certificateClient(
        TestCertificate $certificate = TestCertificate::User,
        bool $useSsl = true,
    ): LdapClient {
        return $this->getClient($certificate->applyTo(
            (new ClientOptions())
                ->setPort(TestWorker::port())
                ->setServers(['127.0.0.1'])
                ->setSslValidateCert(false)
                ->setUseSsl($useSsl),
        ));
    }

    private function sendServerConsoleEvent(int $event): void
    {
        sapi_windows_generate_ctrl_event(
            $event,
            $this->serverPid(),
        );
    }

    /**
     * @param list<string> $extraArgs
     */
    private static function launchSharedProcess(
        string $mode,
        string $transport,
        array $extraArgs,
    ): void {
        $processArgs = [
            'php',
            '-dpcov.enabled=0',
            __DIR__ . '/../bin/' . $mode . '.php',
            '--transport=' . $transport,
            ...$extraArgs,
        ];

        $process = self::startProcess($processArgs);
        self::waitUntilReady(
            $process,
            self::SERVER_MAX_WAIT_SECONDS,
        );

        self::$sharedProcess = $process;
    }

    /**
     * @param list<string> $command
     */
    private static function startProcess(array $command): Process
    {
        $process = new Process($command);

        // A console event on Windows reaches every process of a group.
        $process->setOptions(['create_process_group' => true]);
        $process->start();

        return $process;
    }

    /**
     * @param list<string> $serverArgs
     */
    private static function servesLdaps(array $serverArgs): bool
    {
        return in_array(
            '--tls=' . TlsMode::Ldaps->value,
            $serverArgs,
            true,
        );
    }

    /**
     * Stops a process and SIGKILLs any descendants, since nested children (provider/upstream) are only cleaned up via
     * the parent's shutdown function, which does not run on a signal kill.
     */
    private static function stopProcessTree(Process $process): void
    {
        $pid = $process->getPid();
        $descendants = $pid !== null
            ? self::descendantPids($pid)
            : [];

        $process->stop(self::SERVER_STOP_TIMEOUT_SECONDS);

        foreach ($descendants as $descendant) {
            if (@posix_kill($descendant, 0)) {
                @posix_kill($descendant, SIGKILL);
            }
        }
    }

    /**
     * Walks the process tree below a pid (via pgrep -P) so descendants can be reaped before they are orphaned.
     *
     * @return list<int>
     */
    private static function descendantPids(int $pid): array
    {
        // Stopping a process there takes its descendants with it.
        if (OperatingSystem::isWindows()) {
            return [];
        }

        $found = [];
        $queue = [$pid];

        while ($queue !== []) {
            $current = array_shift($queue);
            $children = [];
            exec(
                sprintf('pgrep -P %d 2>/dev/null', $current),
                $children,
            );

            foreach ($children as $child) {
                $childPid = (int) trim($child);

                if ($childPid > 0) {
                    $found[] = $childPid;
                    $queue[] = $childPid;
                }
            }
        }

        return $found;
    }

    /**
     * Stops a server that never becomes ready, as it would otherwise keep the port from every later test.
     */
    private static function waitUntilReady(
        Process $process,
        int $maxWaitSeconds,
    ): string {
        try {
            $output = self::waitForProcess(
                $process,
                ServerLauncher::READY_MARKER,
                $maxWaitSeconds,
            );
            if (!$process->isRunning()) {
                throw new Exception(sprintf(
                    'The server exited with code %s right after it was ready. Received: %s',
                    $process->getExitCode() ?? 'unknown',
                    PHP_EOL . $output . $process->getOutput() . $process->getErrorOutput(),
                ));
            }

            return $output;
        } catch (Exception $e) {
            self::stopProcessTree($process);

            throw $e;
        }
    }

    private static function waitForProcess(
        Process $process,
        string $marker,
        int $maxWaitSeconds = self::SERVER_MAX_WAIT_SECONDS,
    ): string {
        $deadline = microtime(true) + $maxWaitSeconds;
        $output = '';

        do {
            $isOver = !$process->isRunning() || microtime(true) >= $deadline;
            $output .= $process->getOutput();
            $process->clearOutput();

            if (str_contains($output, $marker)) {
                return $output;
            }

            usleep(self::SERVER_POLL_INTERVAL_US);
        } while (!$isOver);

        throw new Exception(sprintf(
            'The expected output (%s) was not received %s. Received: %s',
            $marker,
            $process->isRunning()
                ? sprintf(
                    'after %d seconds',
                    $maxWaitSeconds,
                )
                : sprintf(
                    'before the server exited with code %s',
                    $process->getExitCode() ?? 'unknown',
                ),
            PHP_EOL . $output . $process->getErrorOutput(),
        ));
    }
}
