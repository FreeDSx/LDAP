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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\UnsolicitedNotificationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\SimpleBindRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\PcntlRunnerTrait;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\StraySignalTestsTrait;
use Tests\Support\FreeDSx\Ldap\RawClientQueueTrait;
use Tests\Support\FreeDSx\Ldap\Server\FlagFile;

use function array_map;
use function extension_loaded;
use function posix_kill;
use function range;
use function str_repeat;
use function substr_count;

use const SIGSTOP;
use const SIGTERM;

/**
 * Runs the shared runner suite against the PcntlServerRunner.
 */
final class ServerRunnerPcntlTest extends ServerRunnerLimitsTestCase
{
    use PcntlRunnerTrait;
    use RawClientQueueTrait;
    use StraySignalTestsTrait;

    public function testTheProcessesAreNamedAfterWhatTheyDo(): void
    {
        $expected = [
            'freedsx: client',
            'freedsx: main [ldap-server.php]',
        ];
        $this->authenticateUser();

        self::assertSame(
            $expected,
            $this->waitForProcessNames($expected),
        );
    }

    public function testASessionThatCannotFollowAReloadIsEndedAsUnavailable(): void
    {
        $this->requirePosix();
        $flagFile = FlagFile::create();
        $this->createServerProcess(
            'tcp',
            ['--log', '--reload-flag-file=' . $flagFile->path],
        );
        $queue = $this->rawQueue();
        $queue->sendMessage(new LdapMessageRequest(
            1,
            new SimpleBindRequest(
                'cn=user,dc=foo,dc=bar',
                '12345',
            ),
        ));
        $queue->getMessage(1);

        try {
            $flagFile->write('reloaded-parent-only');
            $this->sendServerSignal(SIGHUP);

            $queue->getMessage();
            self::fail('The session continued under the configuration the server moved on from.');
        } catch (UnsolicitedNotificationException $e) {
            self::assertTrue($e->isNoticeOfDisconnection());
            self::assertSame(
                ResultCode::UNAVAILABLE,
                $e->getCode(),
            );
        } finally {
            $queue->close();
            $flagFile->remove();
        }
    }

    public function testAClientWhoseForkFailsIsTurnedAwayAndTheServerKeepsServing(): void
    {
        $this->createServerProcess(
            'tcp',
            ['--log', '--fail-fork=2'],
        );

        self::assertSame(
            [true, false, true],
            [
                $this->bindsUser($this->buildClient('tcp')),
                $this->bindsUser($this->buildClient('tcp')),
                $this->bindsUser($this->buildClient('tcp')),
            ],
        );
        $this->waitForServerOutput('A client connection was rejected.');
    }

    public function testAStoppingServerLogsTheClientItHadToEndAsClosed(): void
    {
        $this->requirePosix();
        $this->createServerProcess(
            'tcp',
            ['--log', '--shutdown-timeout=1'],
        );
        $this->authenticateUser();
        posix_kill(
            $this->serverChildPids()[0],
            SIGSTOP,
        );

        $this->sendServerSignal(SIGTERM);
        $output = $this->waitForServerExit(6.0);

        self::assertSame(
            [1, 1],
            [
                substr_count(
                    $output,
                    ServerEvent::ShutdownForced->messageTemplate(),
                ),
                substr_count(
                    $output,
                    ServerEvent::ClientClosed->messageTemplate(),
                ),
            ],
        );
    }

    public function testTheServerMemoryLimitLowersTheConnectionsTheServerAccepts(): void
    {
        $output = $this->createServerProcess(
            'tcp',
            [
                '--log',
                '--monitor',
                '--server-memory-limit=260000000',
                '--max-held-request-size=100000000',
            ],
        );
        $connectionsMax = $this->readConnectionsMax();
        $second = $this->buildClient('tcp');
        $third = $this->buildClient('tcp');

        self::assertSame(
            ['2', true, false],
            [
                $connectionsMax,
                $this->bindsUser($second),
                $this->bindsUser($third),
            ],
        );
        self::assertStringContainsString(
            "reason='server_memory_limit' server_memory_limit=260000000 max_connections=2",
            $output,
        );
        $this->waitForServerOutput("reason='connection_limit' max_connections=2");
    }

    public function testMoreConnectionsFitTheServerMemoryLimitWithOpcache(): void
    {
        if (!extension_loaded('Zend OPcache')) {
            self::markTestSkipped('Requires the opcache extension.');
        }

        self::assertGreaterThan(
            $this->connectionsFittingWithOpcache('0') + 40,
            $this->connectionsFittingWithOpcache('1'),
        );
    }

    public function testAReloadKeepsTheServerMemoryLimitTheServerStartedWith(): void
    {
        $flagFile = FlagFile::create();

        try {
            $this->createServerProcess(
                'tcp',
                [
                    '--log',
                    '--monitor',
                    '--server-memory-limit=260000000',
                    '--max-held-request-size=100000000',
                    '--reload-flag-file=' . $flagFile->path,
                ],
            );
            $flagFile->write('more-server-memory');
            $this->sendServerSignal(SIGHUP);
            $this->waitForServerOutput(ServerEvent::ReloadApplied->messageTemplate());

            self::assertSame(
                '2',
                $this->readConnectionsMax(),
            );
        } finally {
            $flagFile->remove();
        }
    }

    public function testARequestLargerThanTheServerMemoryLimitLeavesEachConnectionIsRefused(): void
    {
        $this->createServerProcess(
            'tcp',
            ['--server-memory-limit=2147483648'],
        );
        $this->authenticateAdmin();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $this->ldapClient()->create(self::groupOf(40_000));
    }

    /**
     * @return array<string, array{Entry, int}>
     */
    public static function largeEntryProvider(): array
    {
        return [
            'a few large photos' => [
                Entry::fromArray(
                    'cn=large,dc=foo,dc=bar',
                    [
                        'cn' => 'large',
                        'sn' => 'Test',
                        'objectClass' => 'inetOrgPerson',
                        'jpegPhoto' => [
                            'a' . self::bytes(1_000_000),
                            'b' . self::bytes(1_000_000),
                            'c' . self::bytes(500_000),
                        ],
                    ],
                ),
                0,
            ],
            'a group of many members' => [
                self::groupOf(10_000),
                10_000,
            ],
        ];
    }

    #[DataProvider('largeEntryProvider')]
    public function testALargeAddFitsWhatTheServerMemoryLimitLeavesEachConnection(
        Entry $entry,
        int $seededEntries,
    ): void {
        $this->createServerProcess(
            'tcp',
            [
                '--server-memory-limit=2147483648',
                '--entries=' . $seededEntries,
            ],
        );

        $this->asAdmin(static fn(LdapClient $admin) => $admin->create($entry));

        self::assertNotNull($this->ldapClient()->read(
            'cn=large,dc=foo,dc=bar',
            ['cn'],
        ));
    }

    /**
     * The parent reloads first, then each connection child applies it for itself.
     */
    protected function reloadServer(): void
    {
        $this->sendServerSignal(SIGHUP);
        $this->waitForServerOutput('A client connection applied the reloaded configuration.');
    }

    protected function serverStartupSeconds(): int
    {
        return 60;
    }

    private function connectionsFittingWithOpcache(string $enabled): int
    {
        $this->createServerProcess(
            'tcp',
            ['--monitor', '--server-memory-limit=2147483648'],
            phpArgs: [
                '-dopcache.enable_cli=' . $enabled,
                '-dopcache.jit=off',
            ],
        );

        return (int) $this->readConnectionsMax();
    }

    private function readConnectionsMax(): ?string
    {
        $this->authenticateAdmin();

        return $this->ldapClient()
            ->readOrFail(
                'cn=monitor',
                ['connectionsMax'],
            )
            ->get('connectionsMax')
            ?->firstValue();
    }

    private static function groupOf(int $members): Entry
    {
        return Entry::fromArray(
            'cn=large,dc=foo,dc=bar',
            [
                'cn' => 'large',
                'objectClass' => 'groupOfNames',
                'member' => array_map(
                    static fn(int $i): string => "cn=entry-{$i},dc=foo,dc=bar",
                    range(
                        1,
                        $members,
                    ),
                ),
            ],
        );
    }

    private static function bytes(int $count): string
    {
        return str_repeat(
            'x',
            $count,
        );
    }
}
