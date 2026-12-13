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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\ServerProtocolHandler;

use Closure;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Control\Sync\SyncDoneControl;
use FreeDSx\Ldap\Control\Sync\SyncRequestControl;
use FreeDSx\Ldap\Control\Sync\SyncStateControl;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\CancelRequest;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncRefreshDelete;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncRefreshPresent;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Protocol\DecodeFailureResponder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\Response\OutOfSequenceResponder;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseWriter;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerSyncHandler;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedBatch;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\LinkedLeafWitness;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeStream;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ReplicaId;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageSlice;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Operation\OperationOutcome;
use FreeDSx\Ldap\Server\Operation\OperationResult;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Sync\Provider\SyncCookie;
use FreeDSx\Ldap\Sync\Provider\SyncPersistStreamer;
use FreeDSx\Ldap\Sync\Provider\SyncResultProjector;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\CallbackSleeper;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class ServerSyncHandlerTest extends TestCase
{
    use ServerContainerTrait;

    private const ORIGIN = 'test-origin';

    private const UUID_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

    private const UUID_B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';

    private const UUID_C = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';

    private ServerQueue&MockObject $queue;

    private ReadBackendInterface&MockObject $backend;

    private ReadEntryInterface&MockObject $entries;

    private FilterEvaluatorInterface&MockObject $filterEvaluator;

    private AccessControlInterface&MockObject $accessControl;

    private TokenInterface $token;

    private InMemoryChangeJournal $journal;

    private ChangeStream $changeStream;

    private SyncResultProjector $syncProjector;

    private SyncPersistStreamer $persistStreamer;

    private ServerSyncHandler $subject;

    /**
     * @var list<?LdapMessageRequest> cancel/abandon signals the persist loop polls, in order
     */
    private array $cancelSignals = [];

    /**
     * @var list<LdapMessageResponse>
     */
    private array $sent = [];

    /**
     * @var list<string> DNs the ACL hides from the consumer
     */
    private array $hiddenDns = [];

    private bool $filterMatches = true;

    private ?bool $searchedWithDerived = null;

    private ?SearchLimits $searchedWithin = null;

    /**
     * @var array<string, Entry> live entries the change stream reads back by entryUUID, keyed by DN
     */
    private array $liveEntries = [];

    /**
     * @var list<Entry> entries returned by backend::search() for a full refresh
     */
    private array $searchEntries = [];

    private Closure $onFind;

    protected function setUp(): void
    {
        $this->queue = $this->createMock(ServerQueue::class);
        $this->backend = $this->createMock(ReadBackendInterface::class);
        $this->entries = $this->createMock(ReadEntryInterface::class);
        $this->filterEvaluator = $this->createMock(FilterEvaluatorInterface::class);
        $this->accessControl = $this->createMock(AccessControlInterface::class);
        $this->token = $this->createMock(TokenInterface::class);
        $this->journal = new InMemoryChangeJournal(new ReplicaId(self::ORIGIN));

        $this->accessControl
            ->method('isEntryVisible')
            ->willReturnCallback(fn(TokenInterface $token, Entry $entry): bool => !in_array(
                $entry->getDn()->toString(),
                $this->hiddenDns,
                true,
            ));
        $this->filterEvaluator
            ->method('evaluate')
            ->willReturnCallback(fn(): bool => $this->filterMatches);
        $this->backend
            ->method('search')
            ->willReturnCallback(function (
                SearchRequest $request,
                SubentryVisibility $subentries,
                ControlBag $controls = new ControlBag(),
                ?SearchLimits $limits = null,
                ?PageSlice $slice = null,
                bool $withDerived = true,
            ): EntryStream {
                $this->searchedWithDerived = $withDerived;
                $this->searchedWithin = $limits;

                return EntryStream::of($this->stream(...$this->searchEntries));
            });
        $this->onFind = static function (): void {};
        $this->entries
            ->method('findByUuid')
            ->willReturnCallback(function (string $uuid): ?Entry {
                ($this->onFind)();

                return $this->liveEntryHolding($uuid);
            });
        $this->queue
            ->method('sendMessages')
            ->willReturnCallback(function (iterable $messages): ServerQueue {
                foreach ($messages as $message) {
                    if (!$message instanceof LdapMessageResponse) {
                        continue;
                    }

                    $this->sent[] = $message;
                }

                return $this->queue;
            });
        $this->queue
            ->method('pollMessage')
            ->willReturnCallback(fn(): ?LdapMessageRequest => array_shift($this->cancelSignals));

        $this->changeStream = new ChangeStream(
            $this->journal,
            pageSize: 1,
        );
        $this->syncProjector = new SyncResultProjector(
            accessControl: $this->accessControl,
            filterEvaluator: $this->filterEvaluator,
            schema: SchemaResource::Core->load(),
            linkedLeaves: $this->fromContainer(LinkedLeafWitness::class),
        );
        $this->persistStreamer = new SyncPersistStreamer(
            entries: $this->entries,
            projector: $this->syncProjector,
            stream: $this->changeStream,
            linked: $this->fromContainer(LinkedAttributes::class),
            sleeper: new CallbackSleeper(),
            namingContexts: $this->fromContainer(NamingContextRegistry::class),
        );

        $this->subject = new ServerSyncHandler(
            backend: $this->backend,
            projector: $this->syncProjector,
            namingContexts: $this->fromContainer(NamingContextRegistry::class),
            changeStream: $this->changeStream,
            persistStreamer: $this->persistStreamer,
        );
    }

    public function test_an_empty_cookie_streams_all_live_entries_as_add(): void
    {
        $this->append(ChangeType::Add, 'cn=a,dc=example,dc=com', self::UUID_A);
        $this->searchEntries = [
            $this->entry('cn=a,dc=example,dc=com', self::UUID_A),
            $this->entry('cn=b,dc=example,dc=com', self::UUID_B),
        ];

        $result = $this->handle(null);

        self::assertSame(
            OperationOutcome::Succeeded,
            $result->outcome(),
        );
        self::assertSame(
            [
                [SyncStateControl::STATE_ADD, self::UUID_A],
                [SyncStateControl::STATE_ADD, self::UUID_B],
            ],
            $this->states(),
        );
        self::assertSame(
            1,
            $this->doneCookie()->seq,
        );
    }

    public function test_a_full_refresh_reads_its_entries_without_the_attributes_computed_per_read(): void
    {
        $this->handle(null);

        self::assertFalse($this->searchedWithDerived);
    }

    public function test_a_full_refresh_is_read_past_the_servers_lookthrough_and_time_limits(): void
    {
        $handler = new ServerSyncHandler(
            backend: $this->backend,
            projector: $this->syncProjector,
            namingContexts: $this->fromContainer(NamingContextRegistry::class),
            limits: new SearchLimits(
                maxSearchTimeLimit: 120,
                maxSearchLookthrough: 5000,
            ),
            changeStream: $this->changeStream,
            persistStreamer: $this->persistStreamer,
        );

        $this->drive(
            $handler,
            $this->syncMessage(null),
        );

        self::assertSame(
            [
                0,
                0,
            ],
            [
                $this->searchedWithin?->maxSearchLookthrough(),
                $this->searchedWithin?->maxSearchTimeLimit(),
            ],
        );
    }

    public function test_the_done_cookie_carries_the_origin(): void
    {
        $this->handle(null);

        self::assertTrue($this->doneCookie()->origin->equals(new ReplicaId(self::ORIGIN)));
    }

    public function test_a_full_refresh_is_a_present_phase(): void
    {
        $this->handle(null);

        self::assertFalse($this->doneControl()->getRefreshDeletes());
    }

    public function test_an_incremental_sync_is_a_delete_phase(): void
    {
        $this->append(ChangeType::Modify, 'cn=a,dc=example,dc=com', self::UUID_A);
        $this->liveEntries['cn=a,dc=example,dc=com'] = $this->entry('cn=a,dc=example,dc=com', self::UUID_A);

        $this->handle($this->cookieAt(0));

        self::assertTrue($this->doneControl()->getRefreshDeletes());
    }

    public function test_an_acl_hidden_entry_is_omitted_from_a_full_refresh(): void
    {
        $this->searchEntries = [
            $this->entry('cn=a,dc=example,dc=com', self::UUID_A),
            $this->entry('cn=b,dc=example,dc=com', self::UUID_B),
        ];
        $this->hiddenDns = ['cn=b,dc=example,dc=com'];

        $this->handle(null);

        self::assertSame(
            [[SyncStateControl::STATE_ADD, self::UUID_A]],
            $this->states(),
        );
    }

    public function test_an_entry_without_a_uuid_is_skipped(): void
    {
        $this->searchEntries = [Entry::create('cn=a,dc=example,dc=com', ['cn' => 'a'])];

        $this->handle(null);

        self::assertSame(
            [],
            $this->states(),
        );
    }

    #[DataProvider('fullRefreshTriggers')]
    public function test_an_unusable_cookie_falls_back_to_a_full_refresh(string $cookie, bool $reloadHint): void
    {
        // A journal record that would surface under an incremental sync, so its absence proves a full refresh.
        $this->append(ChangeType::Modify, 'cn=b,dc=example,dc=com', self::UUID_B);
        $this->searchEntries = [$this->entry('cn=a,dc=example,dc=com', self::UUID_A)];

        $this->handle($cookie, reloadHint: $reloadHint);

        self::assertSame(
            [[SyncStateControl::STATE_ADD, self::UUID_A]],
            $this->states(),
        );
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function fullRefreshTriggers(): iterable
    {
        $content = SyncCookie::contentKey(self::searchRequest());

        yield 'malformed cookie' => [
            '@@not a cookie@@',
            false,
        ];
        yield 'cookie from another origin' => [
            (new SyncCookie(new ReplicaId('other'), 0, $content))->encode(),
            false,
        ];
        yield 'reload hint set' => [
            (new SyncCookie(new ReplicaId(self::ORIGIN), 0, $content))->encode(),
            true,
        ];
        yield 'cookie issued for different content' => [
            (new SyncCookie(
                new ReplicaId(self::ORIGIN),
                0,
                SyncCookie::contentKey(self::searchRequest()->select('cn')),
            ))->encode(),
            false,
        ];
        yield 'cookie issued against a provider rebuilt since' => [
            (new SyncCookie(
                new ReplicaId(self::ORIGIN),
                0,
                $content,
                'a-generation-this-journal-never-had',
            ))->encode(),
            false,
        ];
    }

    public function test_a_valid_cookie_streams_the_delta_as_adds_and_deletes(): void
    {
        $this->append(ChangeType::Modify, 'cn=a,dc=example,dc=com', self::UUID_A);
        $this->append(
            ChangeType::Delete,
            'cn=b,dc=example,dc=com',
            self::UUID_B,
            $this->entry('cn=b,dc=example,dc=com', self::UUID_B),
        );
        $this->liveEntries['cn=a,dc=example,dc=com'] = $this->entry('cn=a,dc=example,dc=com', self::UUID_A);

        $this->handle($this->cookieAt(0));

        self::assertSame(
            [
                [SyncStateControl::STATE_ADD, self::UUID_A],
                [SyncStateControl::STATE_DELETE, self::UUID_B],
            ],
            $this->states(),
        );
        self::assertSame(
            2,
            $this->doneCookie()->seq,
        );
    }

    public function test_repeated_changes_to_one_entry_collapse_to_the_net_effect(): void
    {
        $this->append(ChangeType::Add, 'cn=a,dc=example,dc=com', self::UUID_A);
        $this->append(
            ChangeType::Delete,
            'cn=a,dc=example,dc=com',
            self::UUID_A,
            $this->entry('cn=a,dc=example,dc=com', self::UUID_A),
        );

        $this->handle($this->cookieAt(0));

        self::assertSame(
            [[SyncStateControl::STATE_DELETE, self::UUID_A]],
            $this->states(),
        );
    }

    public function test_a_changed_entry_that_no_longer_matches_the_filter_is_announced_as_a_delete(): void
    {
        $this->append(ChangeType::Modify, 'cn=a,dc=example,dc=com', self::UUID_A);
        $this->liveEntries['cn=a,dc=example,dc=com'] = $this->entry('cn=a,dc=example,dc=com', self::UUID_A);
        $this->filterMatches = false;

        $this->handle($this->cookieAt(0));

        self::assertSame(
            [[SyncStateControl::STATE_DELETE, self::UUID_A]],
            $this->states(),
        );
    }

    public function test_a_changed_entry_renamed_since_the_change_is_sent_from_where_it_lives(): void
    {
        $this->append(ChangeType::Modify, 'cn=a,dc=example,dc=com', self::UUID_A);
        $this->liveEntries['cn=renamed,dc=example,dc=com'] = $this->entry('cn=renamed,dc=example,dc=com', self::UUID_A);

        $this->handle($this->cookieAt(0));

        self::assertSame(
            [[SyncStateControl::STATE_ADD, self::UUID_A]],
            $this->states(),
        );
        self::assertSame(
            ['cn=renamed,dc=example,dc=com'],
            $this->sentEntryDns(),
        );
    }

    public function test_an_entry_vacating_a_dn_is_sent_before_one_that_later_takes_it(): void
    {
        $this->append(
            ChangeType::Modify,
            'cn=a,dc=example,dc=com',
            self::UUID_A,
        );
        $this->append(
            ChangeType::ModRdn,
            'cn=c,dc=example,dc=com',
            self::UUID_B,
        );
        $this->append(
            ChangeType::ModRdn,
            'cn=b,dc=example,dc=com',
            self::UUID_A,
        );
        $this->liveEntries['cn=b,dc=example,dc=com'] = $this->entry(
            'cn=b,dc=example,dc=com',
            self::UUID_A,
        );
        $this->liveEntries['cn=c,dc=example,dc=com'] = $this->entry(
            'cn=c,dc=example,dc=com',
            self::UUID_B,
        );

        $this->handle($this->cookieAt(0));

        self::assertSame(
            ['cn=c,dc=example,dc=com', 'cn=b,dc=example,dc=com'],
            $this->sentEntryDns(),
        );
    }

    public function test_a_changed_entry_moved_out_of_the_content_since_the_change_is_deleted_at_its_last_visible_dn(): void
    {
        $this->append(ChangeType::Modify, 'cn=a,dc=example,dc=com', self::UUID_A);
        $this->liveEntries['cn=a,dc=elsewhere,dc=org'] = $this->entry('cn=a,dc=elsewhere,dc=org', self::UUID_A);

        $this->handle($this->cookieAt(0));

        self::assertSame(
            [[SyncStateControl::STATE_DELETE, self::UUID_A]],
            $this->states(),
        );
        self::assertSame(
            ['cn=a,dc=example,dc=com'],
            $this->sentEntryDns(),
        );
    }

    public function test_another_entry_now_at_the_changed_dn_is_not_sent_in_its_place(): void
    {
        $this->append(ChangeType::Modify, 'cn=a,dc=example,dc=com', self::UUID_A);
        $this->liveEntries['cn=a,dc=example,dc=com'] = $this->entry('cn=a,dc=example,dc=com', self::UUID_B);

        $this->handle($this->cookieAt(0));

        self::assertSame(
            [[SyncStateControl::STATE_DELETE, self::UUID_A]],
            $this->states(),
        );
    }

    public function test_a_changed_entry_gone_since_the_change_is_deleted_at_its_last_visible_dn(): void
    {
        $this->append(ChangeType::Modify, 'cn=a,dc=example,dc=com', self::UUID_A);

        $this->handle($this->cookieAt(0));

        self::assertSame(
            [[SyncStateControl::STATE_DELETE, self::UUID_A]],
            $this->states(),
        );
        self::assertSame(
            ['cn=a,dc=example,dc=com'],
            $this->sentEntryDns(),
        );
    }

    public function test_a_delete_is_not_announced_when_the_consumer_could_not_see_the_entry(): void
    {
        $this->append(
            ChangeType::Delete,
            'cn=secret,dc=example,dc=com',
            self::UUID_B,
            $this->entry('cn=secret,dc=example,dc=com', self::UUID_B),
        );
        $this->hiddenDns = ['cn=secret,dc=example,dc=com'];

        $this->handle($this->cookieAt(0));

        self::assertSame(
            [],
            $this->states(),
        );
    }

    public function test_a_delete_without_a_pre_image_is_not_announced(): void
    {
        $this->append(ChangeType::Delete, 'cn=b,dc=example,dc=com', self::UUID_B);

        $this->handle($this->cookieAt(0));

        self::assertSame(
            [],
            $this->states(),
        );
    }

    public function test_a_cookie_past_the_trim_horizon_gets_a_present_phase_full_refresh(): void
    {
        $this->append(ChangeType::Add, 'cn=a,dc=example,dc=com', self::UUID_A);
        $this->append(ChangeType::Add, 'cn=b,dc=example,dc=com', self::UUID_B);
        $this->append(ChangeType::Delete, 'cn=gone,dc=example,dc=com', self::UUID_A);
        $this->journal->prune(new RetentionPolicy(maxRecords: 1));
        $this->searchEntries = [
            $this->entry('cn=a,dc=example,dc=com', self::UUID_A),
            $this->entry('cn=b,dc=example,dc=com', self::UUID_B),
        ];

        // Cookie at seq 1 is below the retained floor (seq 3), so the incremental path would miss changes.
        $this->handle($this->cookieAt(1));

        self::assertSame(
            [
                [SyncStateControl::STATE_ADD, self::UUID_A],
                [SyncStateControl::STATE_ADD, self::UUID_B],
            ],
            $this->states(),
        );
        self::assertFalse($this->doneControl()->getRefreshDeletes());
    }

    public function test_a_full_refresh_skips_an_entry_with_a_malformed_uuid_without_aborting(): void
    {
        $this->searchEntries = [
            $this->entry('cn=bad,dc=example,dc=com', 'not-a-uuid'),
            $this->entry('cn=b,dc=example,dc=com', self::UUID_B),
        ];

        $this->handle(null);

        self::assertSame(
            [[SyncStateControl::STATE_ADD, self::UUID_B]],
            $this->states(),
        );
        self::assertFalse($this->doneControl()->getRefreshDeletes());
    }

    public function test_a_delete_with_a_malformed_uuid_is_skipped_without_aborting(): void
    {
        $this->append(
            ChangeType::Delete,
            'cn=bad,dc=example,dc=com',
            'not-a-uuid',
            $this->entry('cn=bad,dc=example,dc=com', 'not-a-uuid'),
        );

        $this->handle($this->cookieAt(0));

        self::assertSame(
            [],
            $this->states(),
        );
        self::assertTrue($this->doneControl()->getRefreshDeletes());
    }

    public function test_refresh_and_persist_full_refresh_ends_the_refresh_phase_with_a_present_boundary(): void
    {
        $this->searchEntries = [$this->entry('cn=a,dc=example,dc=com', self::UUID_A)];
        // A pending cancel terminates the persist loop after the boundary is emitted.
        $this->cancelSignals = [new LdapMessageRequest(9, new CancelRequest(1))];

        $this->drive(
            $this->subject,
            $this->syncMessage(null, SyncRequestControl::MODE_REFRESH_AND_PERSIST),
        );

        $boundary = null;
        foreach ($this->sent as $message) {
            if ($message->getResponse() instanceof SyncRefreshPresent) {
                $boundary = $message->getResponse();

                break;
            }
        }

        self::assertInstanceOf(
            SyncRefreshPresent::class,
            $boundary,
        );
        self::assertTrue($boundary->getRefreshDone());
    }

    public function test_refresh_and_persist_is_written_as_a_persistent_stream(): void
    {
        $stream = $this->subject->handleRequest(
            $this->syncMessage(
                null,
                SyncRequestControl::MODE_REFRESH_AND_PERSIST,
            ),
            $this->token,
        );

        self::assertTrue($stream->writerConfig->persistent);
    }

    public function test_refresh_only_is_not_written_as_a_persistent_stream(): void
    {
        $stream = $this->subject->handleRequest(
            $this->syncMessage(null),
            $this->token,
        );

        self::assertFalse($stream->writerConfig->persistent);
    }

    public function test_a_journal_trimmed_during_an_incremental_refresh_ends_it_with_refresh_required(): void
    {
        $this->appendChangesToThreeEntries();
        $this->onFind = fn() => $this->journal->prune(new RetentionPolicy(maxRecords: 1));

        $this->handle($this->cookieAt(0));

        $done = $this->lastSent()->getResponse();
        self::assertInstanceOf(
            SearchResultDone::class,
            $done,
        );
        self::assertSame(
            ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED,
            $done->getResultCode(),
        );
        self::assertNull($this->doneControl()->getCookie());
    }

    public function test_a_journal_trimmed_during_the_refresh_phase_of_refresh_and_persist_ends_it_with_refresh_required(): void
    {
        $this->appendChangesToThreeEntries();
        $this->onFind = fn() => $this->journal->prune(new RetentionPolicy(maxRecords: 1));

        $this->drive(
            $this->subject,
            $this->syncMessage(
                $this->cookieAt(0),
                SyncRequestControl::MODE_REFRESH_AND_PERSIST,
            ),
        );

        $done = $this->lastSent()->getResponse();
        self::assertInstanceOf(
            SearchResultDone::class,
            $done,
        );
        self::assertSame(
            ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED,
            $done->getResultCode(),
        );
        self::assertNull($this->doneControl()->getCookie());
        foreach ($this->sent as $message) {
            self::assertNotInstanceOf(
                SyncRefreshDelete::class,
                $message->getResponse(),
            );
        }
    }

    public function test_sync_is_declined_when_no_change_stream_is_available(): void
    {
        $handler = new ServerSyncHandler(
            backend: $this->backend,
            projector: new SyncResultProjector(
                accessControl: $this->accessControl,
                filterEvaluator: $this->filterEvaluator,
                schema: SchemaResource::Core->load(),
                linkedLeaves: $this->fromContainer(LinkedLeafWitness::class),
            ),
            namingContexts: $this->fromContainer(NamingContextRegistry::class),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $handler->handleRequest(
            $this->syncMessage(null),
            $this->token,
        );
    }

    #[DataProvider('serverConfigurationBases')]
    public function test_a_sync_of_the_server_configuration_is_refused(string $base): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);
        self::expectExceptionMessage('Content synchronization of the server configuration is not supported.');

        $this->subject->handleRequest(
            $this->syncMessageAt($base),
            $this->token,
        );
    }

    #[DataProvider('nodeLocalBases')]
    public function test_a_node_cannot_sync_the_configuration_a_server_keeps_for_itself(string $base): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->handleRequest(
            $this->syncMessageAt($base),
            NodeFixture::token(NodeFixture::entry()),
        );
    }

    #[DataProvider('bindStateFilters')]
    public function test_a_node_cannot_filter_the_shared_configuration_on_bind_state(FilterInterface $filter): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);
        self::expectExceptionMessage(
            'The filter is not supported for content synchronization of the server configuration.',
        );

        $this->subject->handleRequest(
            $this->syncMessageAt(
                ConfigDn::Shared->value,
                $filter,
            ),
            NodeFixture::token(NodeFixture::entry()),
        );
    }

    #[DataProvider('sharedBases')]
    public function test_a_node_syncs_the_shared_configuration(string $base): void
    {
        $this->token = NodeFixture::token(NodeFixture::entry());
        $this->searchEntries = [$this->entry(
            ConfigDn::Limits->value,
            self::UUID_A,
        )];

        $this->drive(
            $this->subject,
            $this->syncMessageAt($base),
        );

        self::assertSame(
            [[SyncStateControl::STATE_ADD, self::UUID_A]],
            $this->states(),
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function serverConfigurationBases(): iterable
    {
        yield from self::nodeLocalBases();
        yield 'the shared subtree' => [ConfigDn::Shared->value];
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function nodeLocalBases(): iterable
    {
        yield 'the configuration root' => [ConfigDn::Root->value];
        yield 'an entry within it' => [ConfigDn::Manager->value];
        yield 'a differently cased root' => ['CN=Config'];
        yield 'an escaped root' => ['cn=conf\69g'];
        yield 'an entry with a multi-valued name' => ['cn=manager+cn=x,cn=config'];
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function sharedBases(): iterable
    {
        yield 'the shared subtree' => [ConfigDn::Shared->value];
        yield 'a section within it' => [ConfigDn::Limits->value];
        yield 'a differently cased subtree' => ['CN=Shared,CN=Config'];
    }

    /**
     * @return iterable<string, array{FilterInterface}>
     */
    public static function bindStateFilters(): iterable
    {
        yield 'a lock' => [Filters::not(Filters::present('pwdAccountLockedTime'))];
        yield 'failures within a conjunction' => [Filters::and(
            Filters::present('objectClass'),
            Filters::present('PWDFAILURETIME'),
        )];
        yield 'an attribute with an option' => [Filters::present('pwdLastSuccess;x-a')];
    }

    private function liveEntryHolding(string $uuid): ?Entry
    {
        foreach ($this->liveEntries as $entry) {
            if ($entry->getUuid() === strtolower($uuid)) {
                return $entry;
            }
        }

        return null;
    }

    private function handle(
        ?string $cookie,
        int $mode = SyncRequestControl::MODE_REFRESH_ONLY,
        bool $reloadHint = false,
    ): OperationResult {
        return $this->drive(
            $this->subject,
            $this->syncMessage($cookie, $mode, $reloadHint),
        );
    }

    /**
     * Drives the handler's stream through the writer, which populates the queue and polls for cancellation.
     */
    private function drive(
        ServerSyncHandler $handler,
        LdapMessageRequest $message,
    ): OperationResult {
        return (new ResponseWriter(
            $this->queue,
            new DecodeFailureResponder(
                $this->queue,
                $this->fromConnectionScope(ServerAuthorization::class),
            ),
            new OutOfSequenceResponder(
                $this->queue,
                $this->fromConnectionScope(ServerAuthorization::class),
            ),
        ))->write(
            $handler->handleRequest(
                $message,
                $this->token,
            ),
            $message->getMessageId(),
        );
    }

    private static function searchRequest(): SearchRequest
    {
        return (new SearchRequest(Filters::present('objectClass')))
            ->base('dc=example,dc=com')
            ->useSubtreeScope();
    }

    private function syncMessage(
        ?string $cookie,
        int $mode = SyncRequestControl::MODE_REFRESH_ONLY,
        bool $reloadHint = false,
    ): LdapMessageRequest {
        return new LdapMessageRequest(
            1,
            self::searchRequest(),
            new SyncRequestControl($mode, $cookie, $reloadHint),
        );
    }

    private function syncMessageAt(
        string $base,
        ?FilterInterface $filter = null,
    ): LdapMessageRequest {
        return new LdapMessageRequest(
            1,
            (new SearchRequest($filter ?? Filters::present('objectClass')))
                ->base($base)
                ->useSubtreeScope(),
            new SyncRequestControl(SyncRequestControl::MODE_REFRESH_ONLY),
        );
    }

    private function cookieAt(int $seq): string
    {
        return (new SyncCookie(
            new ReplicaId(self::ORIGIN),
            $seq,
            SyncCookie::contentKey(self::searchRequest()),
            $this->journal->generation(),
        ))->encode();
    }

    private function append(
        ChangeType $type,
        string $dn,
        string $uuid,
        ?Entry $preImage = null,
    ): void {
        $this->journal->append(new PendingChange(
            changeType: $type,
            dn: new Dn($dn),
            entryUuid: $uuid,
            authzId: AuthzId::anonymous(),
            preImage: $preImage,
        ));
    }

    private function appendChangesToThreeEntries(): void
    {
        foreach ([self::UUID_A => 'cn=a', self::UUID_B => 'cn=b', self::UUID_C => 'cn=c'] as $uuid => $rdn) {
            $dn = "{$rdn},dc=example,dc=com";
            $this->liveEntries[$dn] = $this->entry(
                $dn,
                $uuid,
            );
            $this->append(
                ChangeType::Modify,
                $dn,
                $uuid,
            );
        }
    }

    private function entry(
        string $dn,
        string $uuid,
    ): Entry {
        return Entry::create(
            $dn,
            [
                'cn' => 'x',
                'entryUUID' => $uuid,
            ],
        );
    }

    /**
     * @return Generator<int, Entry, mixed, ?FetchedBatch>
     */
    private function stream(Entry ...$entries): Generator
    {
        foreach ($entries as $entry) {
            yield $entry;
        }

        return null;
    }

    /**
     * The (state, dashed-uuid) of every emitted SearchResultEntry, in order.
     *
     * @return list<array{int, string}>
     */
    private function states(): array
    {
        $states = [];

        foreach ($this->sent as $message) {
            if (!$message->getResponse() instanceof SearchResultEntry) {
                continue;
            }

            $control = $message->controls()->get(Control::OID_SYNC_STATE);
            self::assertInstanceOf(
                SyncStateControl::class,
                $control,
            );
            $states[] = [$control->getState(), $control->decodedUuid()];
        }

        return $states;
    }

    /**
     * @return list<string>
     */
    private function sentEntryDns(): array
    {
        $dns = [];

        foreach ($this->sent as $message) {
            $response = $message->getResponse();

            if ($response instanceof SearchResultEntry) {
                $dns[] = $response->getEntry()->getDn()->toString();
            }
        }

        return $dns;
    }

    private function lastSent(): LdapMessageResponse
    {
        $last = end($this->sent);
        self::assertInstanceOf(
            LdapMessageResponse::class,
            $last,
        );

        return $last;
    }

    private function doneControl(): SyncDoneControl
    {
        $last = $this->lastSent();
        self::assertInstanceOf(
            SearchResultDone::class,
            $last->getResponse(),
        );

        $control = $last->controls()->get(Control::OID_SYNC_DONE);
        self::assertInstanceOf(
            SyncDoneControl::class,
            $control,
        );

        return $control;
    }

    private function doneCookie(): SyncCookie
    {
        return SyncCookie::decode((string) $this->doneControl()->getCookie());
    }
}
