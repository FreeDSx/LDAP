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

use Tests\Integration\FreeDSx\Ldap\Runner\Concern\FiberRunnerTrait;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\SingleProcessTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\StraySignalTestsTrait;
use Tests\Support\FreeDSx\Ldap\RequiresOperatingSystemTrait;
use Tests\Support\FreeDSx\Ldap\Server\FlagFile;

use function array_values;

use const PHP_OS_FAMILY;
use const SIGTERM;

/**
 * Runs the shared runner suite against the runner that serves every client on fibers.
 */
final class ServerRunnerFiberTest extends ServerRunnerLimitsTestCase
{
    use FiberRunnerTrait;
    use RequiresOperatingSystemTrait;
    use SingleProcessTestsTrait;
    use StraySignalTestsTrait;

    private const LITTLE_MEMORY = 50_331_648;

    /**
     * Leaves a process without address space after a few dozen clients.
     */
    private const HUGE_STACK = 4_398_046_511_104;

    /**
     * Few enough that the pipe holds what the server logs about them without being read.
     */
    private const MORE_CLIENTS_THAN_FIT = 100;

    public function testClientsWithoutMemoryForThemAreRejectedUntilOthersLeave(): void
    {
        $this->requireUnix('Windows takes the memory for the whole stack at once.');
        $this->requirePosix();
        $this->createServerWithLittleMemory();
        $this->authenticateUser();

        $clients = $this->openRawClients(self::MORE_CLIENTS_THAN_FIT);
        $this->waitForServerOutput("reason='not_started'");
        $identity = $this->ldapClient()->whoami();
        $this->closeRawClients($clients);

        self::assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $identity,
        );
        self::assertTrue($this->pollUntil(
            fn(): bool => $this->bindsUser($this->buildClient('tcp')),
            timeoutSeconds: 5.0,
        ));
    }

    public function testAServerWithoutMemoryForMoreClientsStillReloadsAndShutsDown(): void
    {
        $this->requirePosix();
        $flagFile = FlagFile::create();
        $this->createServerWithLittleMemory('--reload-flag-file=' . $flagFile->path);

        $clients = $this->openRawClients(self::MORE_CLIENTS_THAN_FIT);
        try {
            $this->waitForServerOutput("reason='not_started'");
            $this->reloadServer();
            $this->sendServerSignal(SIGTERM);
            $this->waitForServerExit(10.0);
        } finally {
            $this->closeRawClients($clients);
            $flagFile->remove();
        }

        self::assertSame(
            0,
            $this->serverExitCode(),
        );
    }

    public function testAQuarterOfTheServerMemoryLimitIsKeptForTheQueryWorkersOfADatabase(): void
    {
        $output = $this->createServerProcess(
            'tcp',
            [
                '--log',
                '--server-memory-limit=120000000',
                '--storage=sqlite',
            ],
        );
        $this->authenticateUser();

        self::assertStringContainsString(
            "reason='memory_below_minimum' memory_limit=90000000",
            $output,
        );
    }

    /**
     * Only Linux holds a process to a limit of its memory, and may refuse it a huge stack from the start.
     */
    private function createServerWithLittleMemory(string ...$args): void
    {
        $this->createServerProcess(
            'tcp',
            [
                '--log',
                PHP_OS_FAMILY === 'Linux'
                    ? '--address-space-left=' . self::LITTLE_MEMORY
                    : '--fiber-stack-size=' . self::HUGE_STACK,
                ...array_values($args),
            ],
        );
    }
}
