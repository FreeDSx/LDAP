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

namespace Tests\Integration\FreeDSx\Ldap\Runner\Concern;

use Closure;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\ConnectionException;
use FreeDSx\Ldap\Exception\UnsolicitedNotificationException;
use FreeDSx\Ldap\Operation\Request\SimpleBindRequest;
use FreeDSx\Ldap\Operation\Response\AddResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\ClientQueue;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Logging\ClientTimedOutReason;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Socket\Exception\IdleTimeoutException;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Support\FreeDSx\Ldap\DripsRequestsTrait;
use Tests\Support\FreeDSx\Ldap\RawClientQueueTrait;
use Tests\Support\FreeDSx\Ldap\Server\FlagFile;
use Tests\Support\FreeDSx\Ldap\Storage\HeldWriterQueue;

use function array_unique;
use function microtime;
use function preg_match_all;
use function usleep;

trait ConnectionTestsTrait
{
    use RawClientQueueTrait;
    use DripsRequestsTrait;

    /**
     * Seconds a write may stall in the stalled-reader test.
     */
    private const STALLED_WRITE_TIMEOUT = 3;

    /**
     * Seconds a request may take to arrive in the dripped-request test.
     */
    private const REQUEST_READ_TIMEOUT = 2;

    public function testAnIdleConnectionReceivesANoticeOfDisconnectionOnShutdown(): void
    {
        $this->createServerProcess(
            'tcp',
            ['--shutdown-timeout=10'],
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

        $this->requestServerShutdown();
        try {
            $this->expectNoticeOfShutdown($queue);
        } finally {
            $queue->close();
        }
    }

    public function testUnbindingFromAServerThatHasShutDownClosesTheClient(): void
    {
        $this->requireUnix('Cannot construct unix based socket on Windows.');
        $this->createServerProcess('unix');
        $this->authenticateUser();
        $this->requestServerShutdown();
        $this->waitForServerExit(10.0);

        $this->ldapClient()->unbind();

        self::assertFalse($this->ldapClient()->isConnected());
    }

    public function testRequestsAfterOneThatTimedOutGetTheirOwnAnswers(): void
    {
        $this->ldapClient()->getOptions()->setTimeoutRead(2);
        $this->authenticateUser();
        $this->timeOut(fn(): mixed => $this->ldapClient()->read());

        self::assertSame(
            [
                'dn:cn=user,dc=foo,dc=bar',
                'dn:cn=user,dc=foo,dc=bar',
            ],
            [
                $this->ldapClient()->whoami(),
                $this->ldapClient()->whoami(),
            ],
        );
    }

    public function testRequestsAfterABindThatTimedOutUseANewConnection(): void
    {
        $this->ldapClient()->getOptions()->setTimeoutRead(2);
        $this->ldapClient()->whoami();
        $this->timeOut(fn() => $this->authenticateUser());
        $identities = [$this->ldapClient()->whoami()];
        $this->authenticateUser();
        $identities[] = $this->ldapClient()->whoami();

        self::assertSame(
            [
                '',
                'dn:cn=user,dc=foo,dc=bar',
            ],
            $identities,
        );
    }

    public function testStartTlsCanBeSentAgainAfterItTimedOut(): void
    {
        $this->ldapClient()->getOptions()->setTimeoutRead(2);
        $this->ldapClient()->whoami();
        $this->timeOut(fn(): mixed => $this->ldapClient()->startTls());
        $this->ldapClient()->startTls();

        self::assertTrue($this->ldapClient()->isEncrypted());
    }

    public function testAWriteInFlightAtShutdownIsAnsweredBeforeTheNoticeOfDisconnection(): void
    {
        $cueFile = FlagFile::absent();
        $this->createServerProcess(
            'tcp',
            [
                '--log',
                '--shutdown-timeout=10',
                '--hold-writes-while=' . $cueFile->path,
            ],
        );

        $queue = $this->rawQueue();
        try {
            $queue->sendMessage(new LdapMessageRequest(
                1,
                new SimpleBindRequest(
                    'cn=admin,dc=foo,dc=bar',
                    '12345',
                ),
            ));
            $queue->getMessage(1);
            $cueFile->write('');
            $queue->sendMessage(new LdapMessageRequest(
                2,
                Operations::add(Entry::fromArray(
                    'cn=held,dc=foo,dc=bar',
                    [
                        'cn' => 'held',
                        'sn' => 'Test',
                        'objectClass' => 'inetOrgPerson',
                    ],
                )),
            ));
            $this->waitForServerOutput(HeldWriterQueue::HELD_MARKER);
            $this->requestServerShutdown();
            $this->waitForServerOutput(ServerEvent::ShutdownDraining->messageTemplate());
            // A pcntl child acts on the signal its parent forwards at its own pace, which this wait leaves room for.
            usleep(200_000);
            $cueFile->remove();

            $response = $queue->getMessage(2)->getResponse();
            self::assertInstanceOf(
                AddResponse::class,
                $response,
            );
            self::assertSame(
                ResultCode::SUCCESS,
                $response->getResultCode(),
            );
            $this->expectNoticeOfShutdown($queue);
        } finally {
            $cueFile->remove();
            $queue->close();
        }
    }

    public function testTheConnectionLimitHoldsAcrossTheWholeServer(): void
    {
        $this->createServerProcess(
            'tcp',
            ['--max-connections=2'],
        );

        $bound = [];
        for ($i = 0; $i < 6; $i++) {
            $client = $this->buildClient('tcp');
            if ($this->bindsUser($client)) {
                $bound[] = $client;
            }
        }

        self::assertCount(
            2,
            $bound,
        );
    }

    public function testTheServerServesAgainOnceClientsPastItsOpenFileLimitLeave(): void
    {
        $this->createServerProcess(
            'tcp',
            ['--log'],
            self::OPEN_FILE_LIMIT,
        );

        $this->closeRawClients($this->openRawClients(100));

        self::assertTrue($this->pollUntil(fn(): bool => $this->bindsUser($this->buildClient('tcp'))));
    }

    public function testFailedAcceptsAreLoggedOnceAndTheClientWaitingOnThemIsServed(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                '--log',
                '--fail-accept=3',
            ],
        );

        $this->authenticateUser();

        self::assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $this->ldapClient()->whoami(),
        );
        // Workers that share a listener each fail to accept the client, and name themselves in what they log.
        preg_match_all(
            '/.*Failed to accept incoming connection\..*/',
            $this->waitForServerOutput('Accepting incoming connections recovered.'),
            $failures,
        );
        self::assertNotSame(
            [],
            $failures[0],
        );
        self::assertSame(
            array_unique($failures[0]),
            $failures[0],
        );
    }

    public function testAClientThatStopsReadingIsDisconnectedAfterOneWriteTimeoutAndOthersAreStillServed(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                '--log',
                '--write-timeout=' . self::STALLED_WRITE_TIMEOUT,
                '--entries=300',
                '--entry-padding=65536',
            ],
        );

        $stalled = $this->boundRawQueue();
        $startedAt = microtime(true);
        $stalled->sendMessage(new LdapMessageRequest(
            2,
            Operations::search(Filters::present('objectClass'))->base('dc=foo,dc=bar'),
        ));

        try {
            $this->waitForServerOutput("reason='" . ClientTimedOutReason::Write->value . "'");
        } finally {
            $stalled->close();
        }

        self::assertLessThan(
            2 * self::STALLED_WRITE_TIMEOUT,
            microtime(true) - $startedAt,
        );
        $this->authenticateUser();
        self::assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $this->ldapClient()->whoami(),
        );
    }

    /**
     * @return array<string, array{bool}>
     */
    public static function transportProvider(): array
    {
        return [
            'plain' => [false],
            'tls' => [true],
        ];
    }

    #[DataProvider('transportProvider')]
    public function testARequestThatTakesTooLongToArriveEndsTheSessionAndOthersAreStillServed(bool $ldaps): void
    {
        $this->createServerProcess(
            'tcp',
            [
                ...($ldaps ? ['--tls=ldaps'] : []),
                '--log',
                '--request-read-timeout=' . self::REQUEST_READ_TIMEOUT,
            ],
        );

        $closedAfter = $this->dripRequestUntilClosed(
            $ldaps,
            4 * self::REQUEST_READ_TIMEOUT,
        );

        self::assertNotNull($closedAfter);
        self::assertLessThan(
            2 * self::REQUEST_READ_TIMEOUT,
            $closedAfter,
        );
        $this->waitForServerOutput("reason='" . ClientTimedOutReason::Read->value . "'");
        $this->authenticateUser();
        self::assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $this->ldapClient()->whoami(),
        );
    }

    public function testAConnectionClosedForARequestTakingTooLongIsCountedInTheMonitor(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                '--log',
                '--monitor',
                '--request-read-timeout=' . self::REQUEST_READ_TIMEOUT,
            ],
        );

        $this->dripRequestUntilClosed(
            false,
            4 * self::REQUEST_READ_TIMEOUT,
        );
        $this->waitForServerOutput("reason='" . ClientTimedOutReason::Read->value . "'");
        $this->authenticateAdmin();

        self::assertSame(
            '1',
            $this->waitForCountedReadTimeouts(),
        );
    }

    public function testAnIdleConnectionOutlivesTheRequestReadTimeout(): void
    {
        $this->createServerProcess(
            'tcp',
            ['--request-read-timeout=1'],
        );
        $this->authenticateUser();

        usleep(1_500_000);

        self::assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $this->ldapClient()->whoami(),
        );
    }

    /**
     * The read timeouts cn=monitor counts once one shows, since a closed connection is folded in at the next sweep.
     */
    private function waitForCountedReadTimeouts(): ?string
    {
        return self::pollFor(
            fn(): ?string => $this->ldapClient()
                ->readOrFail(
                    'cn=monitor',
                    ['connectionsReadTimeouts'],
                )
                ->get('connectionsReadTimeouts')
                ?->firstValue(),
            static fn(?string $counted): bool => $counted !== '0',
            timeoutSeconds: 5.0,
        );
    }

    /**
     * Runs an operation that a paused server leaves unanswered until the client gave up on it.
     *
     * @param Closure(): mixed $operation
     */
    private function timeOut(Closure $operation): void
    {
        $failure = null;
        $this->pauseServer();

        try {
            $operation();
        } catch (ConnectionException $e) {
            $failure = $e->getPrevious();
        } finally {
            $this->resumeServer();
        }

        self::assertInstanceOf(
            IdleTimeoutException::class,
            $failure,
        );
    }

    private function expectNoticeOfShutdown(ClientQueue $queue): void
    {
        try {
            $queue->getMessage();
            self::fail('The connection ended without a notice of disconnection.');
        } catch (UnsolicitedNotificationException $e) {
            self::assertTrue($e->isNoticeOfDisconnection());
            self::assertSame(
                ResultCode::UNAVAILABLE,
                $e->getCode(),
            );
        }
    }
}
