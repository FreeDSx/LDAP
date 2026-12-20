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

namespace Tests\Integration\FreeDSx\Ldap\Search;

use FreeDSx\Ldap\Control\Sync\SyncRequestControl;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Response\ResponseInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\ClientQueue;
use FreeDSx\Ldap\Search\Filters;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\RawClientQueueTrait;

use function count;
use function ksort;
use function microtime;
use function usleep;

/**
 * A search or sync that reads a long while without sending anything still stops on a cancel, abandon or time limit.
 */
abstract class SilentScanCancelTestCase extends ServerTestCase
{
    use RawClientQueueTrait;

    private const SEED_LDIF = __DIR__ . '/../../resources/seed/sync-seed.ldif';

    /**
     * Generated entries, every one withheld from the reader after a delay to keep a scan of them silent.
     */
    private const ENTRIES = 1000;

    private const DELAY_MILLISECONDS = 3;

    /**
     * How long a whole scan of the generated entries takes.
     */
    private const SCAN_SECONDS = self::ENTRIES * self::DELAY_MILLISECONDS / 1000;

    /**
     * How long the client waits after the operation starts before it signals, well inside the scan.
     */
    private const SIGNAL_AFTER_MICROSECONDS = 300_000;

    private const OPERATION_ID = 2;

    private const SIGNAL_ID = 3;

    private const AFTER_ID = 4;

    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        parent::setUp();
    }

    public function testACancelStopsASearchThatSendsNothingLongBeforeItsScanWouldEnd(): void
    {
        $queue = $this->boundRawQueue();
        $queue->sendMessage(new LdapMessageRequest(
            self::OPERATION_ID,
            $this->scan(),
        ));

        $this->assertCanceledSoon($queue);
    }

    public function testAnAbandonStopsASearchThatSendsNothingSoTheNextRequestIsAnsweredSoon(): void
    {
        $queue = $this->boundRawQueue();
        $queue->sendMessage(new LdapMessageRequest(
            self::OPERATION_ID,
            $this->scan(),
        ));

        $this->assertAbandonedSoon($queue);
    }

    public function testACancelStopsAFullRefreshThatSendsNothingLongBeforeItsScanWouldEnd(): void
    {
        $queue = $this->boundRawQueue();
        $queue->sendMessage($this->syncOf(SyncRequestControl::MODE_REFRESH_ONLY));

        $this->assertCanceledSoon($queue);
    }

    public function testAnAbandonStopsAFullRefreshThatSendsNothingSoTheNextRequestIsAnsweredSoon(): void
    {
        $queue = $this->boundRawQueue();
        $queue->sendMessage($this->syncOf(SyncRequestControl::MODE_REFRESH_ONLY));

        $this->assertAbandonedSoon($queue);
    }

    public function testACancelStopsAnIncrementalRefreshThatSendsNothingLongBeforeItsScanWouldEnd(): void
    {
        $cookie = $this->cookieOfAFullPoll();
        $this->changeEveryGeneratedEntry();
        $queue = $this->boundRawQueue();
        $queue->sendMessage($this->syncOf(
            SyncRequestControl::MODE_REFRESH_ONLY,
            $cookie,
        ));

        $this->assertCanceledSoon($queue);
    }

    public function testACancelStopsTheSilentRefreshOfAListenAndTheRequestBehindItIsAnswered(): void
    {
        $queue = $this->boundRawQueue();
        $queue->sendMessage($this->syncOf(SyncRequestControl::MODE_REFRESH_AND_PERSIST));

        $this->assertCanceledSoonWithARequestBehind($queue);
    }

    public function testATimeLimitEndsAFullRefreshThatSendsNothing(): void
    {
        $queue = $this->boundRawQueue();
        $queue->sendMessage(new LdapMessageRequest(
            self::OPERATION_ID,
            $this->scan()->timeLimit(1),
            new SyncRequestControl(SyncRequestControl::MODE_REFRESH_ONLY),
        ));

        self::assertSame(
            [self::OPERATION_ID => ResultCode::TIME_LIMIT_EXCEEDED],
            $this->resultsOf(
                $queue,
                self::OPERATION_ID,
            ),
        );
    }

    /**
     * Server flags shared by every runner and storage.
     *
     * @return list<string>
     */
    protected static function silentScanServerArgs(): array
    {
        return [
            '--seed=' . self::SEED_LDIF,
            '--allow-sync',
            '--entries=' . self::ENTRIES,
            '--slow-hidden-entries=' . self::DELAY_MILLISECONDS,
        ];
    }

    /**
     * Cancels a listen while it reads a burst of changes it withholds, which only forms where the writes outpace it.
     */
    protected function assertACancelStopsASilentBurst(): void
    {
        $cookie = $this->cookieOfAFullPoll();
        $queue = $this->boundRawQueue();
        $queue->sendMessage($this->syncOf(
            SyncRequestControl::MODE_REFRESH_AND_PERSIST,
            $cookie,
        ));
        self::assertSame(
            self::OPERATION_ID,
            $queue->getMessage(self::OPERATION_ID)->getMessageId(),
        );
        $this->changeEveryGeneratedEntry();

        $this->assertCanceledSoonWithARequestBehind($queue);
    }

    private function assertCanceledSoon(ClientQueue $queue): void
    {
        usleep(self::SIGNAL_AFTER_MICROSECONDS);
        $signalledAt = microtime(true);
        $queue->sendMessage(new LdapMessageRequest(
            self::SIGNAL_ID,
            Operations::cancel(self::OPERATION_ID),
        ));

        self::assertSame(
            [
                self::OPERATION_ID => ResultCode::CANCELED,
                self::SIGNAL_ID => ResultCode::SUCCESS,
            ],
            $this->resultsOf(
                $queue,
                self::OPERATION_ID,
                self::SIGNAL_ID,
            ),
        );
        $this->assertSoonAfter($signalledAt);
    }

    private function assertCanceledSoonWithARequestBehind(ClientQueue $queue): void
    {
        usleep(self::SIGNAL_AFTER_MICROSECONDS);
        $signalledAt = microtime(true);
        $queue->sendMessage(
            new LdapMessageRequest(
                self::SIGNAL_ID,
                Operations::cancel(self::OPERATION_ID),
            ),
            new LdapMessageRequest(
                self::AFTER_ID,
                Operations::whoami(),
            ),
        );

        self::assertSame(
            [
                self::OPERATION_ID => ResultCode::CANCELED,
                self::SIGNAL_ID => ResultCode::SUCCESS,
                self::AFTER_ID => ResultCode::SUCCESS,
            ],
            $this->resultsOf(
                $queue,
                self::OPERATION_ID,
                self::SIGNAL_ID,
                self::AFTER_ID,
            ),
        );
        $this->assertSoonAfter($signalledAt);
    }

    private function assertAbandonedSoon(ClientQueue $queue): void
    {
        usleep(self::SIGNAL_AFTER_MICROSECONDS);
        $signalledAt = microtime(true);
        $queue->sendMessage(
            new LdapMessageRequest(
                self::SIGNAL_ID,
                Operations::abandon(self::OPERATION_ID),
            ),
            new LdapMessageRequest(
                self::AFTER_ID,
                Operations::whoami(),
            ),
        );
        $answer = $queue->getMessage(self::AFTER_ID);

        self::assertSame(
            ResultCode::SUCCESS,
            $this->resultCodeOf($answer->getResponse()),
        );
        $this->assertSoonAfter($signalledAt);
    }

    private function assertSoonAfter(float $signalledAt): void
    {
        self::assertLessThan(
            self::SCAN_SECONDS / 2,
            microtime(true) - $signalledAt,
        );
    }

    /**
     * The result code each message ID ends with, read past the entries and sync messages a listen sends before it.
     *
     * @return array<int, int>
     */
    private function resultsOf(
        ClientQueue $queue,
        int ...$messageIds,
    ): array {
        $results = [];

        while (count($results) < count($messageIds)) {
            $message = $queue->getMessage();
            $response = $message->getResponse();

            if ($response instanceof LdapResult) {
                $results[$message->getMessageId()] = $response->getResultCode();
            }
        }
        ksort($results);

        return $results;
    }

    private function resultCodeOf(ResponseInterface|LdapResult $response): ?int
    {
        return $response instanceof LdapResult
            ? $response->getResultCode()
            : null;
    }

    private function scan(): SearchRequest
    {
        return Operations::search(Filters::present('employeeNumber'))
            ->base('dc=foo,dc=bar')
            ->useSubtreeScope();
    }

    private function syncOf(
        int $mode,
        ?string $cookie = null,
    ): LdapMessageRequest {
        return new LdapMessageRequest(
            self::OPERATION_ID,
            $this->scan(),
            new SyncRequestControl(
                $mode,
                $cookie,
            ),
        );
    }

    private function cookieOfAFullPoll(): string
    {
        $this->ldapClient()->getOptions()->setTimeoutRead((int) (self::SCAN_SECONDS * 3));
        $this->authenticateUser();
        $sync = $this->ldapClient()->syncRepl(Filters::present('employeeNumber'));
        $sync->request()
            ->base('dc=foo,dc=bar')
            ->useSubtreeScope();
        $sync->poll();

        $cookie = $sync->getCookie();
        self::assertNotNull($cookie);

        return $cookie;
    }

    private function changeEveryGeneratedEntry(): void
    {
        $this->asAdmin(static function (LdapClient $admin): void {
            for ($i = 1; $i <= self::ENTRIES; $i++) {
                $admin->sendAndReceive(Operations::modify(
                    "cn=entry-{$i},dc=foo,dc=bar",
                    Change::replace(
                        'sn',
                        "Changed {$i}",
                    ),
                ));
            }
        });
    }
}
