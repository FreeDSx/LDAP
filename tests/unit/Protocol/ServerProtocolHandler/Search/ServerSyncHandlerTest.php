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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\ServerProtocolHandler\Search;

use Closure;
use DateInterval;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Control\Sync\SyncDoneControl;
use FreeDSx\Ldap\Control\Sync\SyncRequestControl;
use FreeDSx\Ldap\Control\Sync\SyncStateControl;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\AbandonRequest;
use FreeDSx\Ldap\Operation\Request\CancelRequest;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncIdSet;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncRefreshDelete;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncRefreshPresent;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Protocol\DecodeFailureResponder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\Response\Cancellation;
use FreeDSx\Ldap\Protocol\Queue\Response\OutOfSequenceResponder;
use FreeDSx\Ldap\Protocol\Queue\Response\QueueWriterConfig;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseWriter;
use FreeDSx\Ldap\Protocol\Queue\Response\SignalPoller;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission\SearchResultGateFactory;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Search\ServerSyncHandler;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyEvaluator;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NodeCredentialPolicies;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\AliasResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\EntryLocator;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\JournalLapsedException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OperationSignalledException;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedBatch;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\LinkedLeafWitness;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeStream;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ReplicaId;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\OperationSignalInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchReadOptions;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Operation\OperationOutcome;
use FreeDSx\Ldap\Server\Operation\OperationResult;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups\GroupWatch;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups\WatchedGroups;
use FreeDSx\Ldap\Sync\Provider\Access\NodeWithholding;
use FreeDSx\Ldap\Sync\Provider\Access\SyncAccessGuard;
use FreeDSx\Ldap\Sync\Provider\Access\SyncAudienceFactory;
use FreeDSx\Ldap\Sync\Provider\Cookie\SyncCheckpoints;
use FreeDSx\Ldap\Sync\Provider\Cookie\SyncCookie;
use FreeDSx\Ldap\Sync\Provider\Result\SyncResultProjector;
use FreeDSx\Ldap\Sync\Provider\Source\PollInterval;
use FreeDSx\Ldap\Sync\Provider\Source\SyncBaseLocator;
use FreeDSx\Ldap\Sync\Provider\Source\SyncChanges;
use FreeDSx\Ldap\Sync\Provider\Source\SyncPersistStreamer;
use FreeDSx\Ldap\Sync\Provider\Source\SyncRefresher;
use Generator;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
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

    private const UUID_BASE = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';

    private const UUID_SHARED = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee';

    private ServerQueue&MockObject $queue;

    private ReadBackendInterface&MockObject $backend;

    private ReadEntryInterface&MockObject $entries;

    private FilterEvaluatorInterface&MockObject $filterEvaluator;

    private AccessControlInterface&MockObject $accessControl;

    private TokenInterface $token;

    private InMemoryChangeJournal $journal;

    private ServerSyncHandler $subject;

    private SyncAudienceFactory $audiences;

    /**
     * @var list<?LdapMessageRequest> cancel/abandon signals the persist loop polls, in order
     */
    private array $cancelSignals = [];

    /**
     * @var list<?LdapMessageRequest> requests read behind a refreshOnly stream, in order
     */
    private array $waitingRequests = [];

    /**
     * @var list<LdapMessageResponse>
     */
    private array $sent = [];

    /**
     * @var list<string> DNs the ACL hides from the consumer
     */
    private array $hiddenDNs = [];

    private bool $filterMatches = true;

    /**
     * @var array<string, Entry> live entries the change stream reads back by entryUUID, keyed by DN
     */
    private array $liveEntries = [];

    /**
     * @var array<string, Entry> entries a sync's base can name, keyed by normalized DN
     */
    private array $bases = [];

    /**
     * @var list<Entry> entries returned by backend::search() for a full refresh
     */
    private array $searchEntries = [];

    private Closure $onFind;

    private Closure $onSearchEntry;

    private ?OperationSignalInterface $searchSignal = null;

    private FrozenClock $clock;

    /**
     * @var Closure(): bool whether the journal changed a group deciding the node's credentials
     */
    private Closure $groupChanges;

    protected function setUp(): void
    {
        $this->groupChanges = static fn(): bool => false;
        $this->clock = FrozenClock::fromString('2026-01-01 00:00:00');
        $this->queue = $this->createMock(ServerQueue::class);
        $this->backend = $this->createMock(ReadBackendInterface::class);
        $this->entries = $this->createMock(ReadEntryInterface::class);
        $this->filterEvaluator = $this->createMock(FilterEvaluatorInterface::class);
        $this->accessControl = $this->createMock(AccessControlInterface::class);
        $this->token = NodeFixture::token(NodeFixture::entry());
        $this->journal = new InMemoryChangeJournal(new ReplicaId(self::ORIGIN));

        $this->accessControl
            ->method('isEntryVisible')
            ->willReturnCallback(fn(TokenInterface $token, Entry $entry): bool => !in_array(
                $entry->getDn()->toString(),
                $this->hiddenDNs,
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
                ControlBag $controls,
                SearchReadOptions $read,
            ): EntryStream {
                $this->searchSignal = $read->signal;

                return EntryStream::of($this->stream(...$this->searchEntries));
            });
        $this->onFind = static function (): void {};
        $this->onSearchEntry = static function (): void {};
        $this->storeBase(
            'dc=example,dc=com',
            self::UUID_BASE,
        );
        $this->storeBase(
            ConfigDn::Shared->value,
            self::UUID_SHARED,
        );
        $node = NodeFixture::entry();
        $this->entries
            ->method('find')
            ->willReturnCallback(fn(Dn $dn): ?Entry => $this->bases[$dn->normalizedString()] ?? (
                $dn->equals($node->getDn())
                    ? $node
                    : null
            ));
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
        $this->queue
            ->method('readWaitingRequest')
            ->willReturnCallback(fn(): ?LdapMessageRequest => array_shift($this->waitingRequests));

        $stream = new ChangeStream(
            $this->journal,
            pageSize: 1,
        );
        $projector = new SyncResultProjector(
            accessControl: $this->accessControl,
            filterEvaluator: $this->filterEvaluator,
            linkedLeaves: $this->fromContainer(LinkedLeafWitness::class),
        );

        $changes = new SyncChanges(
            entries: $this->entries,
            projector: $projector,
            stream: $stream,
            linked: $this->fromContainer(LinkedAttributes::class),
        );
        $checkpoints = new SyncCheckpoints($stream);
        $bases = new SyncBaseLocator(
            $this->entries,
            new AliasResolver($this->entries),
            new EntryLocator(
                $this->entries,
                $this->fromContainer(NamingContextRegistry::class),
            ),
        );
        $schema = SchemaResource::Core->load();
        $groups = $this->createStub(GroupWatch::class);
        $groups
            ->method('watch')
            ->willReturn(new WatchedGroups());
        $groups
            ->method('isTouched')
            ->willReturnCallback(fn(): bool => ($this->groupChanges)());
        $this->audiences = new SyncAudienceFactory(
            $this->fromContainer(SearchResultGateFactory::class),
            $schema,
            $this->fromContainer(CredentialPolicyEvaluator::class),
            new NodeCredentialPolicies(
                $this->entries,
                $schema,
                new AttributeTypeSpelling($schema),
            ),
            $this->fromContainer(NamingContextRegistry::class),
            $groups,
        );

        $this->subject = new ServerSyncHandler(
            access: new SyncAccessGuard(
                $this->fromContainer(NamingContextRegistry::class),
                new NodeWithholding(),
            ),
            audiences: $this->audiences,
            refresher: new SyncRefresher(
                $this->backend,
                $projector,
                $changes,
            ),
            checkpoints: $checkpoints,
            streamer: new SyncPersistStreamer(
                changes: $changes,
                checkpoints: $checkpoints,
                poll: new PollInterval(new CallbackSleeper()),
                bases: $bases,
            ),
            clock: $this->clock,
            bases: $bases,
            requestedBase: null,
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
        $this->hiddenDNs = ['cn=b,dc=example,dc=com'];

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

    public function test_an_unusable_cookie_falls_back_to_a_full_refresh(): void
    {
        // A journal record that would surface under an incremental sync, so its absence proves a full refresh.
        $this->append(
            ChangeType::Modify,
            'cn=b,dc=example,dc=com',
            self::UUID_B,
        );
        $this->searchEntries = [$this->entry(
            'cn=a,dc=example,dc=com',
            self::UUID_A,
        )];

        $this->handle('@@not a cookie@@');

        self::assertSame(
            [[SyncStateControl::STATE_ADD, self::UUID_A]],
            $this->states(),
        );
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
            $this->sentEntryDNs(),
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
            $this->sentEntryDNs(),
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
            $this->sentEntryDNs(),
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
            $this->sentEntryDNs(),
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
        $this->hiddenDNs = ['cn=secret,dc=example,dc=com'];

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

    public function test_a_cookie_past_a_change_to_a_watched_group_gets_a_present_phase_full_refresh(): void
    {
        $this->groupChanges = static fn(): bool => true;
        $this->append(
            ChangeType::Modify,
            'cn=b,dc=example,dc=com',
            self::UUID_B,
        );
        $this->searchEntries = [
            $this->entry(
                'cn=a,dc=example,dc=com',
                self::UUID_A,
            ),
            $this->entry(
                'cn=b,dc=example,dc=com',
                self::UUID_B,
            ),
        ];

        $this->handle($this->cookieAt(0));

        self::assertSame(
            [
                [SyncStateControl::STATE_ADD, self::UUID_A],
                [SyncStateControl::STATE_ADD, self::UUID_B],
            ],
            $this->states(),
        );
        self::assertFalse($this->doneControl()->getRefreshDeletes());
    }

    public function test_a_cookie_past_changes_to_no_watched_group_resumes(): void
    {
        $this->append(
            ChangeType::Modify,
            'cn=a,dc=example,dc=com',
            self::UUID_A,
        );
        $this->liveEntries['cn=a,dc=example,dc=com'] = $this->entry(
            'cn=a,dc=example,dc=com',
            self::UUID_A,
        );

        $this->handle($this->cookieAt(0));

        self::assertSame(
            [[SyncStateControl::STATE_ADD, self::UUID_A]],
            $this->states(),
        );
        self::assertTrue($this->doneControl()->getRefreshDeletes());
    }

    public function test_a_lapse_while_reading_group_changes_gets_a_present_phase_full_refresh(): void
    {
        $this->groupChanges = static fn(): bool => throw new JournalLapsedException(0);
        $this->append(
            ChangeType::Modify,
            'cn=a,dc=example,dc=com',
            self::UUID_A,
        );
        $this->searchEntries = [$this->entry(
            'cn=a,dc=example,dc=com',
            self::UUID_A,
        )];

        $this->handle($this->cookieAt(0));

        self::assertFalse($this->doneControl()->getRefreshDeletes());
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

    public function test_a_cookie_whose_seq_now_names_another_change_gets_a_present_phase_full_refresh(): void
    {
        $this->appendEntryA(ChangeType::Add);
        $this->searchEntries = [$this->entryA()];

        $this->handle($this->cookieAt(
            1,
            'a-token-from-a-history-this-journal-lost',
        ));

        self::assertSame(
            [[SyncStateControl::STATE_ADD, self::UUID_A]],
            $this->states(),
        );
        self::assertFalse($this->doneControl()->getRefreshDeletes());
    }

    public function test_a_cookie_past_the_head_gets_a_present_phase_full_refresh(): void
    {
        $this->appendEntryA(ChangeType::Add);
        $this->searchEntries = [$this->entryA()];

        $this->handle($this->cookieAt(
            5,
            'a-token-from-a-history-this-journal-lost',
        ));

        self::assertFalse($this->doneControl()->getRefreshDeletes());
    }

    public function test_a_cookie_at_the_newest_pruned_change_resumes_incrementally(): void
    {
        $this->appendEntryA(ChangeType::Add);
        $this->appendEntryA(ChangeType::Modify);
        $pruned = $this->journal->head();
        $this->appendEntryA(ChangeType::Modify);
        $this->journal->prune(new RetentionPolicy(maxRecords: 1));
        $this->liveEntries['cn=a,dc=example,dc=com'] = $this->entryA();

        $this->handle($this->cookieAt(
            $pruned->seq,
            $pruned->token,
        ));

        self::assertSame(
            [[SyncStateControl::STATE_ADD, self::UUID_A]],
            $this->states(),
        );
        self::assertTrue($this->doneControl()->getRefreshDeletes());
    }

    public function test_the_done_cookie_carries_the_head_of_the_journal(): void
    {
        $this->appendEntryA(ChangeType::Add);

        $this->handle(null);

        self::assertEquals(
            $this->journal->head(),
            $this->doneCookie()->position(),
        );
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
        // A cancel polled after the boundary terminates the persist loop.
        $this->cancelSignals = [
            null,
            self::cancelOfTheSync(),
        ];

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

    public function test_refresh_only_is_polled_for_a_cancel_while_it_is_written(): void
    {
        $stream = $this->subject->handleRequest(
            $this->syncMessage(null),
            $this->token,
        );

        self::assertSame(
            QueueWriterConfig::POLL_INTERVAL,
            $stream->writerConfig->signalInterval,
        );
        self::assertNotNull($stream->cancellation);
    }

    public function test_a_cancel_during_a_full_refresh_only_ends_it_canceled_without_a_cookie(): void
    {
        $this->searchEntries = $this->numberedEntries(QueueWriterConfig::POLL_INTERVAL + 10);
        $this->waitingRequests = [self::cancelOfTheSync()];

        $this->handle(null);

        self::assertCount(
            QueueWriterConfig::POLL_INTERVAL,
            $this->sentEntryDNs(),
        );
        self::assertSame(
            [ResultCode::CANCELED, null, false, 9, ExtendedResponse::class],
            $this->canceledEnding(),
        );
    }

    public function test_a_cancel_a_full_refresh_finds_while_it_sends_nothing_ends_it_canceled_without_a_cookie(): void
    {
        $this->searchEntries = $this->numberedEntries(5);
        $this->onSearchEntry = function (): void {
            self::assertInstanceOf(
                Cancellation::class,
                $this->searchSignal,
            );
            $this->searchSignal->offer(self::cancelOfTheSync());

            throw new OperationSignalledException();
        };

        $this->handle(null);

        self::assertCount(
            1,
            $this->sentEntryDNs(),
        );
        self::assertSame(
            [ResultCode::CANCELED, null, false, 9, ExtendedResponse::class],
            $this->canceledEnding(),
        );
    }

    public function test_a_full_refresh_read_stopped_with_no_signal_held_is_not_ended_as_a_success(): void
    {
        $this->searchEntries = $this->numberedEntries(5);
        $this->onSearchEntry = static function (): void {
            throw new OperationSignalledException();
        };

        $this->expectException(OperationSignalledException::class);

        $this->handle(null);
    }

    public function test_a_cancel_during_an_incremental_refresh_only_ends_it_canceled_as_a_delete_phase(): void
    {
        foreach ($this->numberedEntries(QueueWriterConfig::POLL_INTERVAL + 10) as $entry) {
            $this->liveEntries[$entry->getDn()->toString()] = $entry;
            $this->append(
                ChangeType::Modify,
                $entry->getDn()->toString(),
                (string) $entry->get('entryUUID')?->firstValue(),
            );
        }
        $this->waitingRequests = [self::cancelOfTheSync()];

        $this->handle($this->cookieAt(0));

        self::assertCount(
            QueueWriterConfig::POLL_INTERVAL,
            $this->sentEntryDNs(),
        );
        self::assertSame(
            [ResultCode::CANCELED, null, true, 9, ExtendedResponse::class],
            $this->canceledEnding(),
        );
    }

    public function test_an_abandon_during_a_refresh_only_ends_it_without_a_response(): void
    {
        $this->searchEntries = $this->numberedEntries(QueueWriterConfig::POLL_INTERVAL + 10);
        $this->waitingRequests = [new LdapMessageRequest(
            9,
            new AbandonRequest(1),
        )];

        $this->handle(null);

        self::assertCount(
            QueueWriterConfig::POLL_INTERVAL,
            $this->sent,
        );
    }

    public function test_a_cancel_during_the_refresh_of_refresh_and_persist_ends_it_before_the_persist_stage(): void
    {
        $this->searchEntries = $this->numberedEntries(3);
        $this->cancelSignals = [self::cancelOfTheSync()];

        $this->handle(
            null,
            SyncRequestControl::MODE_REFRESH_AND_PERSIST,
        );

        self::assertSame(
            [
                SearchResultEntry::class,
                SearchResultDone::class,
                ExtendedResponse::class,
            ],
            array_map(
                static fn(LdapMessageResponse $message): string => $message->getResponse()::class,
                $this->sent,
            ),
        );
        self::assertSame(
            [ResultCode::CANCELED, null, false, 9, ExtendedResponse::class],
            $this->canceledEnding(),
        );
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

    public function test_a_refresh_stops_before_the_entry_past_the_requested_size_limit(): void
    {
        $this->searchEntries = $this->numberedEntries(3);

        $result = $this->drive(
            $this->subject,
            $this->limitedSyncMessage(
                null,
                SyncRequestControl::MODE_REFRESH_ONLY,
                sizeLimit: 2,
            ),
        );

        self::assertSame(
            OperationOutcome::Succeeded,
            $result->outcome(),
        );
        self::assertCount(
            2,
            $this->sentEntryDNs(),
        );
        self::assertSame(
            [ResultCode::SIZE_LIMIT_EXCEEDED, 0],
            $this->lastResult(),
        );
    }

    public function test_a_refresh_of_exactly_the_requested_size_limit_succeeds(): void
    {
        $this->searchEntries = $this->numberedEntries(2);

        $this->drive(
            $this->subject,
            $this->limitedSyncMessage(
                null,
                SyncRequestControl::MODE_REFRESH_ONLY,
                sizeLimit: 2,
            ),
        );

        self::assertSame(
            [ResultCode::SUCCESS, 1],
            $this->lastResult(),
        );
    }

    public function test_deletes_sent_as_a_set_do_not_count_toward_the_requested_size_limit(): void
    {
        $this->appendEntryA(ChangeType::Modify);
        $this->liveEntries['cn=a,dc=example,dc=com'] = $this->entryA();

        foreach ([self::UUID_B => 'cn=b', self::UUID_C => 'cn=c'] as $uuid => $rdn) {
            $dn = "{$rdn},dc=example,dc=com";
            $this->append(
                ChangeType::Delete,
                $dn,
                $uuid,
                $this->entry(
                    $dn,
                    $uuid,
                ),
            );
        }

        $this->drive(
            $this->subject,
            $this->limitedSyncMessage(
                $this->cookieAt(0),
                SyncRequestControl::MODE_REFRESH_ONLY,
                sizeLimit: 1,
            ),
        );

        self::assertSame(
            [SearchResultEntry::class, SyncIdSet::class, SearchResultDone::class],
            $this->sentTypes(),
        );
        self::assertSame(
            [ResultCode::SUCCESS, 1],
            $this->lastResult(),
        );
    }

    public function test_a_refresh_and_persist_over_the_requested_size_limit_ends_before_the_persist_stage(): void
    {
        $this->searchEntries = $this->numberedEntries(3);
        $this->cancelSignals = [
            null,
            null,
            null,
            self::cancelOfTheSync(),
        ];

        $this->drive(
            $this->subject,
            $this->limitedSyncMessage(
                null,
                SyncRequestControl::MODE_REFRESH_AND_PERSIST,
                sizeLimit: 1,
            ),
        );

        self::assertSame(
            [SearchResultEntry::class, SearchResultDone::class],
            $this->sentTypes(),
        );
        self::assertSame(
            [ResultCode::SIZE_LIMIT_EXCEEDED, 0],
            $this->lastResult(),
        );
    }

    public function test_an_incremental_refresh_sent_past_its_time_limit_ends_with_time_limit_exceeded(): void
    {
        $this->appendChangesToThreeEntries();
        $this->onFind = fn() => $this->passTheTimeLimit();

        $failure = $this->failureOf($this->limitedSyncMessage(
            $this->cookieAt(0),
            SyncRequestControl::MODE_REFRESH_ONLY,
            timeLimit: 1,
        ));

        self::assertSame(
            ResultCode::TIME_LIMIT_EXCEEDED,
            $failure->getCode(),
        );
        self::assertCount(
            1,
            $this->sentEntryDNs(),
        );
    }

    public function test_a_time_limit_passed_after_the_last_change_ends_a_refresh_only_before_its_result(): void
    {
        $this->appendEntryA(ChangeType::Modify);
        $this->liveEntries['cn=a,dc=example,dc=com'] = $this->entryA();
        $this->onFind = fn() => $this->passTheTimeLimit();

        $failure = $this->failureOf($this->limitedSyncMessage(
            $this->cookieAt(0),
            SyncRequestControl::MODE_REFRESH_ONLY,
            timeLimit: 1,
        ));

        self::assertSame(
            ResultCode::TIME_LIMIT_EXCEEDED,
            $failure->getCode(),
        );
        self::assertSame(
            [SearchResultEntry::class],
            $this->sentTypes(),
        );
    }

    public function test_a_time_limit_passed_after_the_last_entry_of_a_full_refresh_ends_it_before_its_result(): void
    {
        $this->searchEntries = [$this->entryA()];
        $this->onSearchEntry = fn() => $this->passTheTimeLimit();

        $failure = $this->failureOf($this->limitedSyncMessage(
            null,
            SyncRequestControl::MODE_REFRESH_ONLY,
            timeLimit: 1,
        ));

        self::assertSame(
            ResultCode::TIME_LIMIT_EXCEEDED,
            $failure->getCode(),
        );
        self::assertSame(
            [SearchResultEntry::class],
            $this->sentTypes(),
        );
    }

    public function test_a_time_limit_passed_after_the_last_change_ends_a_listen_before_its_boundary(): void
    {
        $this->appendEntryA(ChangeType::Modify);
        $this->liveEntries['cn=a,dc=example,dc=com'] = $this->entryA();
        $this->onFind = fn() => $this->passTheTimeLimit();
        $this->cancelSignals = [
            null,
            null,
            self::cancelOfTheSync(),
        ];

        $failure = $this->failureOf($this->limitedSyncMessage(
            $this->cookieAt(0),
            SyncRequestControl::MODE_REFRESH_AND_PERSIST,
            timeLimit: 1,
        ));

        self::assertSame(
            ResultCode::TIME_LIMIT_EXCEEDED,
            $failure->getCode(),
        );
        self::assertSame(
            [SearchResultEntry::class],
            $this->sentTypes(),
        );
    }

    public function test_a_cancel_after_the_time_limit_passed_still_ends_the_refresh_canceled(): void
    {
        $this->appendEntryA(ChangeType::Modify);
        $this->liveEntries['cn=a,dc=example,dc=com'] = $this->entryA();
        $this->onFind = fn() => $this->passTheTimeLimit();
        $this->cancelSignals = [self::cancelOfTheSync()];

        $this->drive(
            $this->subject,
            $this->limitedSyncMessage(
                $this->cookieAt(0),
                SyncRequestControl::MODE_REFRESH_AND_PERSIST,
                timeLimit: 1,
            ),
        );

        self::assertSame(
            [ResultCode::CANCELED, null, true, 9, ExtendedResponse::class],
            $this->canceledEnding(),
        );
    }

    public function test_a_refresh_without_a_requested_time_limit_is_not_held_to_one(): void
    {
        $this->appendChangesToThreeEntries();
        $this->onFind = fn() => $this->passTheTimeLimit();

        $this->handle($this->cookieAt(0));

        self::assertCount(
            3,
            $this->sentEntryDNs(),
        );
        self::assertSame(
            [ResultCode::SUCCESS, 1],
            $this->lastResult(),
        );
    }

    public function test_a_sync_the_access_rules_refuse_is_refused(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->handleRequest(
            $this->syncMessageAt(ConfigDn::Root->value),
            $this->token,
        );
    }

    public function test_a_read_only_node_whose_entry_is_gone_is_denied_access(): void
    {
        $this->token = NodeFixture::token(NodeFixture::entry('edge2'));

        try {
            $this->handle(null);
            self::fail('The sync was served.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                $e->getCode(),
            );
        }
        self::assertSame(
            [],
            $this->sent,
        );
    }

    public function test_an_identity_that_is_not_a_node_is_sent_only_what_its_search_returns(): void
    {
        $this->token = BindToken::fromDn('cn=user,dc=example,dc=com');
        $this->searchEntries = [Entry::create(
            'cn=a,dc=example,dc=com',
            [
                'cn' => 'x',
                'userPassword' => '{BCRYPT}$2y$10$abcdefghijklmnopqrstuv',
                'entryUUID' => self::UUID_A,
            ],
        )];

        $this->handle(null);

        $sent = [];
        foreach ($this->sent as $message) {
            $response = $message->getResponse();

            if ($response instanceof SearchResultEntry) {
                $sent[] = $response;
            }
        }
        self::assertCount(
            1,
            $sent,
        );
        self::assertNull($sent[0]->getEntry()->get('userPassword'));
        self::assertNotNull($sent[0]->getEntry()->get('cn'));
    }

    public function test_a_node_syncs_the_shared_configuration(): void
    {
        $this->token = NodeFixture::token(NodeFixture::entry());
        $this->searchEntries = [$this->entry(
            ConfigDn::Limits->value,
            self::UUID_A,
        )];

        $this->drive(
            $this->subject,
            $this->syncMessageAt(ConfigDn::Shared->value),
        );

        self::assertSame(
            [[SyncStateControl::STATE_ADD, self::UUID_A]],
            $this->states(),
        );
    }

    public function test_a_full_refresh_of_a_base_that_is_gone_answers_no_such_object(): void
    {
        $this->bases = [];

        self::assertSame(
            ResultCode::NO_SUCH_OBJECT,
            $this->failureOf($this->syncMessage(null))->getCode(),
        );
    }

    public function test_an_incremental_refresh_of_a_base_that_is_gone_answers_no_such_object(): void
    {
        $this->appendEntryA(ChangeType::Delete);
        $this->bases = [];

        self::assertSame(
            ResultCode::NO_SUCH_OBJECT,
            $this->failureOf($this->syncMessage($this->cookieAt(0)))->getCode(),
        );
    }

    public function test_a_base_the_consumer_cannot_see_succeeds_alike_for_a_full_and_an_incremental_refresh(): void
    {
        $this->hiddenDNs = ['dc=example,dc=com'];
        $this->appendEntryA(ChangeType::Delete);

        $this->handle(null);
        $full = $this->lastResult();
        $this->handle($this->cookieAt(0));

        self::assertSame(
            [
                [ResultCode::SUCCESS, 1],
                [ResultCode::SUCCESS, 1],
            ],
            [
                $full,
                $this->lastResult(),
            ],
        );
    }

    public function test_a_base_deleted_during_the_refresh_of_refresh_and_persist_ends_it_with_refresh_required(): void
    {
        $this->searchEntries = $this->numberedEntries(1);
        $this->onSearchEntry = function (): void {
            $this->bases = [];
            $this->appendEntryA(ChangeType::Delete);
        };

        $this->handle(
            null,
            SyncRequestControl::MODE_REFRESH_AND_PERSIST,
        );

        self::assertSame(
            [ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED, 1],
            $this->lastResult(),
        );
        self::assertSame(
            [
                SearchResultEntry::class,
                SyncRefreshPresent::class,
                SearchResultDone::class,
            ],
            $this->sentTypes(),
        );
    }

    private function storeBase(
        string $dn,
        string $uuid,
    ): void {
        $this->bases[(new Dn($dn))->normalizedString()] = $this->entry(
            $dn,
            $uuid,
        );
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
            new SignalPoller(
                new DecodeFailureResponder(
                    $this->queue,
                    $this->fromConnectionScope(ServerAuthorization::class),
                ),
                new OutOfSequenceResponder(
                    $this->queue,
                    $this->fromConnectionScope(ServerAuthorization::class),
                ),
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

    private function limitedSyncMessage(
        ?string $cookie,
        int $mode,
        int $sizeLimit = 0,
        int $timeLimit = 0,
    ): LdapMessageRequest {
        return new LdapMessageRequest(
            1,
            self::searchRequest()
                ->sizeLimit($sizeLimit)
                ->timeLimit($timeLimit),
            new SyncRequestControl(
                $mode,
                $cookie,
            ),
        );
    }

    private function failureOf(LdapMessageRequest $message): OperationException
    {
        try {
            $this->drive(
                $this->subject,
                $message,
            );
        } catch (OperationException $e) {
            return $e;
        }

        self::fail('The sync was expected to fail.');
    }

    private function passTheTimeLimit(): void
    {
        $this->clock->setTo($this->clock->now()->add(new DateInterval('PT2S')));
    }

    private function syncMessageAt(string $base): LdapMessageRequest
    {
        return new LdapMessageRequest(
            1,
            (new SearchRequest(Filters::present('objectClass')))
                ->base($base)
                ->useSubtreeScope(),
            new SyncRequestControl(SyncRequestControl::MODE_REFRESH_ONLY),
        );
    }

    private function cookieAt(
        int $seq,
        string $token = '',
    ): string {
        return (new SyncCookie(
            new ReplicaId(self::ORIGIN),
            $seq,
            SyncCookie::contentKey(
                self::searchRequest(),
                $this->token,
                $this->audiences->forRequest(
                    self::searchRequest(),
                    $this->token,
                    false,
                )->credentials->marker(),
            ),
            $this->journal->generation(),
            $token,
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

    private function appendEntryA(ChangeType $type): void
    {
        $this->append(
            $type,
            'cn=a,dc=example,dc=com',
            self::UUID_A,
        );
    }

    private function entryA(): Entry
    {
        return $this->entry(
            'cn=a,dc=example,dc=com',
            self::UUID_A,
        );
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
     * @return list<Entry>
     */
    private function numberedEntries(int $count): array
    {
        $entries = [];

        for ($i = 1; $i <= $count; $i++) {
            $entries[] = $this->entry(
                "cn=entry-{$i},dc=example,dc=com",
                sprintf(
                    '%08x-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
                    $i,
                ),
            );
        }

        return $entries;
    }

    private static function cancelOfTheSync(): LdapMessageRequest
    {
        return new LdapMessageRequest(
            9,
            new CancelRequest(1),
        );
    }

    /**
     * The sync's result code, cookie and refreshDeletes, then the message ID and type of the answer to the cancel.
     *
     * @return list<mixed>
     */
    private function canceledEnding(): array
    {
        $done = $this->sent[count($this->sent) - 2];
        $cancelResponse = $this->lastSent();
        $doneResponse = $done->getResponse();
        self::assertInstanceOf(
            SearchResultDone::class,
            $doneResponse,
        );
        $doneControl = $done->controls()->getByClass(SyncDoneControl::class);

        return [
            $doneResponse->getResultCode(),
            $doneControl?->getCookie(),
            $doneControl?->getRefreshDeletes(),
            $cancelResponse->getMessageId(),
            $cancelResponse->getResponse()::class,
        ];
    }

    /**
     * The result code the sync ended with and the number of controls on it.
     *
     * @return array{int, int}
     */
    private function lastResult(): array
    {
        $last = $this->lastSent();
        $done = $last->getResponse();
        self::assertInstanceOf(
            SearchResultDone::class,
            $done,
        );

        return [
            $done->getResultCode(),
            $last->controls()->count(),
        ];
    }

    /**
     * @return list<class-string>
     */
    private function sentTypes(): array
    {
        return array_map(
            static fn(LdapMessageResponse $message): string => $message->getResponse()::class,
            $this->sent,
        );
    }

    /**
     * @return Generator<int, Entry, mixed, ?FetchedBatch>
     */
    private function stream(Entry ...$entries): Generator
    {
        foreach ($entries as $entry) {
            yield $entry;
            ($this->onSearchEntry)();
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
    private function sentEntryDNs(): array
    {
        $entryDNs = [];

        foreach ($this->sent as $message) {
            $response = $message->getResponse();

            if ($response instanceof SearchResultEntry) {
                $entryDNs[] = $response->getEntry()->getDn()->toString();
            }
        }

        return $entryDNs;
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
