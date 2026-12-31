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
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\RunnerArgsTrait;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;

use function array_diff;
use function array_map;
use function array_values;
use function escapeshellarg;
use function exec;
use function implode;
use function sort;
use function sprintf;

/**
 * Starts servers under the runner a subclass names, and controls their processes.
 */
abstract class ServerRunnerTestCase extends ServerTestCase
{
    use RunnerArgsTrait;

    /**
     * Enough files to start and serve a few clients, and far fewer than the clients a test opens.
     */
    protected const OPEN_FILE_LIMIT = 64;

    public static function setUpBeforeClass(): void
    {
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
     * The names of the server's processes once they are as expected, or the last ones seen.
     *
     * @param list<string> $expected
     * @return list<string>
     */
    protected function waitForProcessNames(array $expected): array
    {
        return self::pollFor(
            $this->processNames(...),
            static fn(array $names): bool => $names === $expected,
        );
    }

    /**
     * Stops every process that serves clients, which a shell resumes after a while if the test never does.
     */
    protected function pauseServer(): void
    {
        $this->requireUnix('Windows has no signal that pauses a process.');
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
        $this->requestServerReload();
        $this->waitForServerOutput('Server configuration reloaded');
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

    /**
     * @return list<string>
     */
    private function processNames(): array
    {
        $names = [];
        exec(
            sprintf(
                'ps -ww -o args= -p %s',
                implode(
                    ',',
                    [
                        $this->serverPid(),
                        ...$this->serverChildPids(),
                    ],
                ),
            ),
            $names,
        );
        sort($names);

        return $names;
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
