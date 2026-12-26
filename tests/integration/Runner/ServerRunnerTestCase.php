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

use FreeDSx\Ldap\Exception\ConnectionException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\TaskProcess;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\BackgroundTaskTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\ConnectionTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\ReloadTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\RequestBudgetTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\RequestLimitsTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\SessionEndingLimitTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\StorageMemoryTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\TlsTestsTrait;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\RawClientQueueTrait;
use Tests\Support\FreeDSx\Ldap\TestWorker;

use function array_diff;
use function array_map;
use function array_values;
use function escapeshellarg;
use function exec;
use function extension_loaded;
use function implode;
use function sprintf;

/**
 * Behavior that runs against every server runner.
 */
abstract class ServerRunnerTestCase extends ServerTestCase
{
    use TlsTestsTrait;
    use RequestLimitsTestsTrait;
    use RequestBudgetTestsTrait;
    use SessionEndingLimitTestsTrait;
    use ConnectionTestsTrait;
    use ReloadTestsTrait;
    use StorageMemoryTestsTrait;
    use BackgroundTaskTestsTrait;
    use RawClientQueueTrait;

    /**
     * Enough files to start and serve a few clients, and far fewer than the clients a test opens.
     */
    protected const OPEN_FILE_LIMIT = 64;

    public static function setUpBeforeClass(): void
    {
        if (!static::isRunnerAvailable()) {
            return;
        }
        parent::setUpBeforeClass();

        static::initSharedServer(
            'ldap-server',
            'tcp',
            static::runnerArgs(),
        );
    }

    public static function tearDownAfterClass(): void
    {
        parent::tearDownAfterClass();
        static::tearDownSharedServer();
    }

    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        parent::setUp();
    }

    /**
     * Appends the runner selection to every server this suite starts, including the per-test ones.
     *
     * @param list<string> $extraArgs
     * @param list<string> $phpArgs
     */
    protected function createServerProcess(
        string $transport,
        array $extraArgs = [],
        ?int $openFileLimit = null,
        array $phpArgs = [],
    ): string {
        return parent::createServerProcess(
            $transport,
            [...$extraArgs, ...static::runnerArgs()],
            $openFileLimit,
            $phpArgs,
        );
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

    /**
     * The server's child processes, apart from a pool's process for the background tasks.
     *
     * @return list<int>
     */
    protected function serverChildPids(): array
    {
        return array_values(array_diff(
            $this->pidsFrom('pgrep -P ' . $this->serverPid()),
            $this->taskProcessPids(),
        ));
    }

    /**
     * The pool's process for the background tasks, as a list holding at most that one.
     *
     * @return list<int>
     */
    protected function taskProcessPids(): array
    {
        return $this->pidsFrom(sprintf(
            'pgrep -P %d -f %s',
            $this->serverPid(),
            escapeshellarg(TaskProcess::TITLE),
        ));
    }

    /**
     * Stops every process that serves clients, which a shell resumes after a while if the test never does.
     */
    protected function pauseServer(): void
    {
        exec(sprintf(
            'kill -STOP %1$s; (sleep 20; kill -CONT %1$s) > /dev/null 2>&1 &',
            $this->servingPids(),
        ));
    }

    protected function resumeServer(): void
    {
        exec('kill -CONT ' . $this->servingPids());
    }

    protected function reloadServer(): void
    {
        $this->sendServerSignal(SIGHUP);
        $this->waitForServerOutput('Server configuration reloaded');
    }

    protected function makeFlagFile(): string
    {
        $flagFile = sys_get_temp_dir() . '/freedsx_runner_reload_' . uniqid('', true);
        file_put_contents(
            $flagFile,
            '',
        );

        return $flagFile;
    }

    /**
     * Hook for subclasses to name the runner the server runs under.
     *
     * @return list<string>
     */
    protected static function runnerArgs(): array
    {
        return [];
    }

    /**
     * Whether this runner can run here, which the pcntl one cannot without process control.
     */
    protected static function isRunnerAvailable(): bool
    {
        return extension_loaded('pcntl')
            && extension_loaded('posix');
    }

    protected function bindsUser(LdapClient $client): bool
    {
        try {
            $client->sendAndReceive(Operations::bind(
                'cn=user,dc=foo,dc=bar',
                '12345',
            ));
        } catch (ConnectionException) {
            return false;
        }

        return true;
    }

    private function servingPids(): string
    {
        return implode(
            ' ',
            [
                $this->serverPid(),
                ...$this->serverChildPids(),
            ],
        );
    }

    /**
     * @return list<int>
     */
    private function pidsFrom(string $command): array
    {
        $pids = [];
        exec(
            $command,
            $pids,
        );

        return array_map(
            intval(...),
            $pids,
        );
    }
}
