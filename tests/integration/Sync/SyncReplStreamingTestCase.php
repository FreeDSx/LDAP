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

namespace Tests\Integration\FreeDSx\Ldap\Sync;

use Closure;
use FreeDSx\Ldap\Control\Sync\SyncDoneControl;
use FreeDSx\Ldap\Control\Sync\SyncRequestControl;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Exception\CancelRequestException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\ClientQueue;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Sync\SyncRepl;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\RawClientQueueTrait;

/**
 * Shared end-to-end coverage of a sync refresh stopped while it is still being written.
 */
abstract class SyncReplStreamingTestCase extends ServerTestCase
{
    use RawClientQueueTrait;

    private const SEED_LDIF = __DIR__ . '/../../resources/seed/sync-seed.ldif';

    /**
     * Padded entries that outgrow the socket buffers and keep the refresh being written when the first one arrives.
     */
    private const STREAM_ENTRIES = 128;

    private const ENTRY_PADDING = 65536;

    private const SYNC_ID = 2;

    private const CANCEL_ID = 3;

    private const AFTER_ID = 4;

    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        parent::setUp();
    }

    public function testACancelDuringARefreshOnlyPollEndsItCanceledBeforeTheWholeRefresh(): void
    {
        $this->assertCanceledPartway(SyncRequestControl::MODE_REFRESH_ONLY);
    }

    public function testACancelDuringTheRefreshOfAListenEndsItBeforeThePersistStage(): void
    {
        $this->assertCanceledPartway(SyncRequestControl::MODE_REFRESH_AND_PERSIST);
    }

    public function testAnAbandonDuringARefreshOnlyPollEndsItWithoutAResponse(): void
    {
        $this->assertAbandonedPartway(SyncRequestControl::MODE_REFRESH_ONLY);
    }

    public function testAnAbandonDuringTheRefreshOfAListenEndsItWithoutAResponse(): void
    {
        $this->assertAbandonedPartway(SyncRequestControl::MODE_REFRESH_AND_PERSIST);
    }

    public function testAPollCanceledFromItsEntryHandlerEndsWithoutAnError(): void
    {
        $received = 0;

        $this->streamingSync()
            ->useContinueOnCancel()
            ->poll(static function () use (&$received): void {
                if (++$received === 1) {
                    throw new CancelRequestException();
                }
            });

        self::assertLessThan(
            self::STREAM_ENTRIES,
            $received,
        );
    }

    public function testAnInitialPollPastItsTimeLimitEndsWithTimeLimitExceeded(): void
    {
        $sync = $this->streamingSync();
        $sync->request()->timeLimit(1);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::TIME_LIMIT_EXCEEDED);

        $sync->poll($this->pauseAfterTheFirstEntry());
    }

    public function testAnIncrementalPollPastItsTimeLimitEndsWithTimeLimitExceeded(): void
    {
        $sync = $this->streamingSyncSinceEveryEntryChanged();
        $sync->request()->timeLimit(1);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::TIME_LIMIT_EXCEEDED);

        $sync->poll($this->pauseAfterTheFirstEntry());
    }

    public function testAnIncrementalListenPastItsTimeLimitEndsWithTimeLimitExceededBeforeThePersistStage(): void
    {
        $sync = $this->streamingSyncSinceEveryEntryChanged();
        $sync->request()->timeLimit(1);
        $sync->useRefreshDoneHandler(static function (): never {
            throw new CancelRequestException();
        });

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::TIME_LIMIT_EXCEEDED);

        $sync->listen($this->pauseAfterTheFirstEntry());
    }

    /**
     * Server flags shared by every runner.
     *
     * @return list<string>
     */
    protected static function streamingServerArgs(): array
    {
        return [
            '--storage=sqlite',
            '--seed=' . self::SEED_LDIF,
            '--allow-sync',
            '--entries=' . self::STREAM_ENTRIES,
            '--entry-padding=' . self::ENTRY_PADDING,
        ];
    }

    private function assertCanceledPartway(int $mode): void
    {
        $queue = $this->boundRawQueue();
        $queue->sendMessage(new LdapMessageRequest(
            self::SYNC_ID,
            $this->streamingRequest(),
            new SyncRequestControl($mode),
        ));
        self::assertInstanceOf(
            SearchResultEntry::class,
            $queue->getMessage()->getResponse(),
        );
        $queue->sendMessage(new LdapMessageRequest(
            self::CANCEL_ID,
            Operations::cancel(self::SYNC_ID),
        ));

        [$before, $done] = $this->readToDone($queue);
        $doneControl = $done->controls()->getByClass(SyncDoneControl::class);
        $answer = $queue->getMessage();
        $answerResponse = $answer->getResponse();

        self::assertLessThan(
            self::STREAM_ENTRIES - 1,
            count($before),
        );
        self::assertSame(
            [SearchResultEntry::class],
            array_values(array_unique($before)),
        );
        self::assertSame(
            [ResultCode::CANCELED, null, false],
            [$this->resultCodeOf($done), $doneControl?->getCookie(), $doneControl?->getRefreshDeletes()],
        );
        self::assertInstanceOf(
            ExtendedResponse::class,
            $answerResponse,
        );
        self::assertSame(
            [self::CANCEL_ID, ResultCode::SUCCESS],
            [$answer->getMessageId(), $answerResponse->getResultCode()],
        );
    }

    private function assertAbandonedPartway(int $mode): void
    {
        $queue = $this->boundRawQueue();
        $queue->sendMessage(new LdapMessageRequest(
            self::SYNC_ID,
            $this->streamingRequest(),
            new SyncRequestControl($mode),
        ));
        self::assertInstanceOf(
            SearchResultEntry::class,
            $queue->getMessage()->getResponse(),
        );
        $queue->sendMessage(
            new LdapMessageRequest(
                self::CANCEL_ID,
                Operations::abandon(self::SYNC_ID),
            ),
            new LdapMessageRequest(
                self::AFTER_ID,
                Operations::whoami(),
            ),
        );
        $entries = 1;

        do {
            $message = $queue->getMessage();
            $isSync = $message->getMessageId() === self::SYNC_ID;
            self::assertFalse(
                $isSync && !$message->getResponse() instanceof SearchResultEntry,
                'The abandoned sync sent something other than an entry.',
            );
            $entries += $isSync ? 1 : 0;
        } while ($isSync && $entries <= self::STREAM_ENTRIES);

        self::assertSame(
            self::AFTER_ID,
            $message->getMessageId(),
        );
        self::assertLessThan(
            self::STREAM_ENTRIES,
            $entries,
        );
    }

    /**
     * The type of each sync message read before its SearchResultDone, then the SearchResultDone.
     *
     * @return array{list<class-string>, LdapMessageResponse}
     */
    private function readToDone(ClientQueue $queue): array
    {
        $before = [];

        for ($read = 0; $read <= self::STREAM_ENTRIES; $read++) {
            $message = $queue->getMessage();
            self::assertSame(
                self::SYNC_ID,
                $message->getMessageId(),
            );

            if ($message->getResponse() instanceof SearchResultDone) {
                return [$before, $message];
            }
            $before[] = $message->getResponse()::class;
        }

        self::fail('The sync sent no SearchResultDone after its whole refresh.');
    }

    private function resultCodeOf(LdapMessageResponse $message): ?int
    {
        $response = $message->getResponse();

        return $response instanceof SearchResultDone
            ? $response->getResultCode()
            : null;
    }

    private function streamingSync(): SyncRepl
    {
        $this->ldapClient()->getOptions()->setTimeoutRead(3);
        $this->authenticateUser();
        $sync = $this->ldapClient()->syncRepl(Filters::present('employeeNumber'));
        $sync->request()
            ->base('dc=foo,dc=bar')
            ->useSubtreeScope();

        return $sync;
    }

    /**
     * A sync holding the cookie of a full poll, after which every streamed entry is changed.
     */
    private function streamingSyncSinceEveryEntryChanged(): SyncRepl
    {
        $sync = $this->streamingSync();
        $sync->poll();
        self::assertNotNull($sync->getCookie());

        $this->asAdmin(static function (LdapClient $admin): void {
            for ($i = 1; $i <= self::STREAM_ENTRIES; $i++) {
                $admin->sendAndReceive(Operations::modify(
                    "cn=entry-{$i},dc=foo,dc=bar",
                    Change::replace(
                        'sn',
                        'Changed',
                    ),
                ));
            }
        });

        return $sync;
    }

    /**
     * An entry handler that holds the first entry past a time limit of one second.
     */
    private function pauseAfterTheFirstEntry(): Closure
    {
        $isFirst = true;

        return static function () use (&$isFirst): void {
            if ($isFirst) {
                $isFirst = false;
                usleep(1_250_000);
            }
        };
    }

    private function streamingRequest(): SearchRequest
    {
        return Operations::search(Filters::present('employeeNumber'))
            ->base('dc=foo,dc=bar')
            ->useSubtreeScope();
    }
}
