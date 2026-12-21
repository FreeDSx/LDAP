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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Provider\Source;

use Closure;
use FreeDSx\Ldap\Control\Sync\SyncDoneControl;
use FreeDSx\Ldap\Control\Sync\SyncStateControl;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\SessionEndedException;
use FreeDSx\Ldap\Operation\Request\AbandonRequest;
use FreeDSx\Ldap\Operation\Request\CancelRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncNewCookie;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Protocol\DecodeFailureResponder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\Response\Cancellation;
use FreeDSx\Ldap\Protocol\Queue\Response\OutOfSequenceResponder;
use FreeDSx\Ldap\Protocol\Queue\Response\QueueWriterConfig;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseWriter;
use FreeDSx\Ldap\Protocol\Queue\Response\SignalPoller;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\AliasResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\EntryLocator;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\JournalLapsedException;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\OperationSignalInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\LinkedLeafWitness;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\JournalPosition;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeScope;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeStream;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ReplicaId;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Operation\OperationOutcomeResult;
use FreeDSx\Ldap\Server\Logging\SessionEndedReason;
use FreeDSx\Ldap\Server\Session\SessionStanding;
use FreeDSx\Ldap\Server\Session\SessionStandingInterface;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialWithholdingInterface;
use FreeDSx\Ldap\Sync\Provider\Access\NoCredentialWithholding;
use FreeDSx\Ldap\Sync\Provider\Cookie\SyncCheckpoints;
use FreeDSx\Ldap\Sync\Provider\Cookie\SyncCookie;
use FreeDSx\Ldap\Sync\Provider\Result\SyncResultProjector;
use FreeDSx\Ldap\Sync\Provider\Source\PollInterval;
use FreeDSx\Ldap\Sync\Provider\Source\SyncBase;
use FreeDSx\Ldap\Sync\Provider\Source\SyncBaseLocator;
use FreeDSx\Ldap\Sync\Provider\Source\SyncChanges;
use FreeDSx\Ldap\Sync\Provider\Source\SyncPersistStreamer;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\CallbackSleeper;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Sync\SyncQueryFixture;

final class SyncPersistStreamerTest extends TestCase
{
    use ServerContainerTrait;

    private const ORIGIN = 'test-origin';

    private const BASE = 'dc=example,dc=com';

    private const ENTRY_DN = 'cn=new,dc=example,dc=com';

    private const ENTRY_UUID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

    private const BASE_UUID = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';

    private const MOVED_DN = 'cn=moved,dc=example,dc=com';

    private const MOVED_UUID = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';

    private ServerQueue&MockObject $queue;

    private ReadEntryInterface&MockObject $entries;

    private TokenInterface&MockObject $token;

    private InMemoryChangeJournal $journal;

    private SyncPersistStreamer $subject;

    /**
     * @var list<LdapMessageResponse>
     */
    private array $sent = [];

    /**
     * @var list<?LdapMessageRequest>
     */
    private array $cancelSignals = [];

    /**
     * @var array<string, Entry>
     */
    private array $liveEntries = [];

    /**
     * @var array<string, Entry> entries the sync's base can name, keyed by normalized DN
     */
    private array $bases = [];

    private int $baseReads = 0;

    private Closure $onSleep;

    private Closure $onFind;

    private SessionStanding $standing;

    private SessionStanding $proxiedStanding;

    protected function setUp(): void
    {
        $this->standing = SessionStanding::current();
        $this->proxiedStanding = SessionStanding::current();
        $this->onSleep = static function (): void {};
        $this->onFind = static function (): void {};
        $this->journal = new InMemoryChangeJournal(new ReplicaId(self::ORIGIN));
        $this->token = $this->createMock(TokenInterface::class);

        $this->queue = $this->createMock(ServerQueue::class);
        $this->queue
            ->method('sendMessages')
            ->willReturnCallback(function (iterable $responses): ServerQueue {
                foreach ($responses as $response) {
                    if ($response instanceof LdapMessageResponse) {
                        $this->sent[] = $response;
                    }
                }

                return $this->queue;
            });
        $this->queue
            ->method('pollMessage')
            ->willReturnCallback(fn(): ?LdapMessageRequest => array_shift($this->cancelSignals));

        $this->bases[(new Dn(self::BASE))->normalizedString()] = $this->entryAt(
            self::BASE,
            self::BASE_UUID,
        );
        $this->entries = $this->createMock(ReadEntryInterface::class);
        $this->entries
            ->method('find')
            ->willReturnCallback(function (Dn $dn): ?Entry {
                $this->baseReads++;

                return $this->bases[$dn->normalizedString()] ?? null;
            });
        $this->entries
            ->method('findByUuid')
            ->willReturnCallback(function (string $uuid): ?Entry {
                ($this->onFind)();

                foreach ($this->liveEntries as $entry) {
                    if ($entry->getUuid() === $uuid) {
                        return $entry;
                    }
                }

                return null;
            });

        $this->subject = $this->streamerOver(new ChangeStream(
            $this->journal,
            pageSize: 1,
        ));
    }

    public function test_a_cancel_closes_the_stream_with_a_canceled_result_and_acknowledges_the_cancel(): void
    {
        $this->cancelSignals = [$this->signal(new CancelRequest(5))];

        $this->drive($this->subject);

        $done = $this->firstSent(fn(LdapMessageResponse $m): bool => $m->getResponse() instanceof SearchResultDone);
        self::assertNotNull($done);
        $response = $done->getResponse();
        self::assertInstanceOf(
            SearchResultDone::class,
            $response,
        );
        self::assertSame(
            ResultCode::CANCELED,
            $response->getResultCode(),
        );
        self::assertSame(
            5,
            $done->getMessageId(),
        );
        self::assertNotNull($done->controls()->getByClass(SyncDoneControl::class));
        self::assertNotNull($this->firstSent(fn(LdapMessageResponse $m): bool => $m->getMessageId() === 9));
    }

    public function test_an_abandon_closes_the_stream_without_any_response(): void
    {
        $this->cancelSignals = [$this->signal(new AbandonRequest(5))];

        $this->drive($this->subject);

        self::assertNull($this->firstSent(
            fn(LdapMessageResponse $m): bool => $m->getResponse() instanceof SearchResultDone,
        ));
        self::assertNotNull($this->firstSent(
            fn(LdapMessageResponse $m): bool => $m->getResponse() instanceof SyncNewCookie,
        ));
    }

    public function test_a_revoked_identity_ends_the_stream_at_the_next_poll(): void
    {
        $this->onSleep = function (): void {
            $this->standing = SessionStanding::revoked();
        };

        try {
            $this->drive($this->subject);
            self::fail('The stream should have ended with a refusal.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                $e->getCode(),
            );
        }
        self::assertNotNull($this->firstSent(
            fn(LdapMessageResponse $m): bool => $m->getResponse() instanceof SyncNewCookie,
        ));
    }

    public function test_an_account_that_can_no_longer_be_used_ends_the_session_at_the_next_poll(): void
    {
        $this->onSleep = function (): void {
            $this->standing = SessionStanding::ended(SessionEndedReason::Disabled);
        };

        $this->expectException(SessionEndedException::class);

        $this->drive($this->subject);
    }

    public function test_a_proxied_search_is_checked_as_the_identity_it_acts_as(): void
    {
        $this->onSleep = function (): void {
            $this->proxiedStanding = SessionStanding::ended(SessionEndedReason::Disabled);
        };

        $this->expectException(SessionEndedException::class);

        $this->drive(
            $this->subject,
            isProxied: true,
        );
    }

    public function test_an_identity_whose_entry_moved_ends_with_refresh_required(): void
    {
        $this->onSleep = function (): void {
            $this->standing = SessionStanding::moved(new Dn(self::MOVED_DN));
        };

        $this->drive($this->subject);

        self::assertSame(
            ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED,
            $this->doneCode(),
        );
    }

    public function test_a_change_that_lands_during_the_loop_is_pushed_as_an_add(): void
    {
        $this->liveEntries[self::ENTRY_DN] = $this->entryAt(
            self::ENTRY_DN,
            self::ENTRY_UUID,
        );
        $this->onSleep = function (): void {
            $this->append(
                self::ENTRY_DN,
                self::ENTRY_UUID,
            );
            $this->cancelSignals[] = $this->signal(new CancelRequest(5));
        };

        $this->drive($this->subject);

        $entry = $this->firstSent(fn(LdapMessageResponse $m): bool => $m->getResponse() instanceof SearchResultEntry);
        self::assertNotNull($entry);
        $response = $entry->getResponse();
        self::assertInstanceOf(
            SearchResultEntry::class,
            $response,
        );
        self::assertSame(
            self::ENTRY_DN,
            $response->getEntry()->getDn()->toString(),
        );
        self::assertSame(
            SyncStateControl::STATE_ADD,
            $entry->controls()->getByClass(SyncStateControl::class)?->getState(),
        );
    }

    public function test_a_base_gone_when_a_change_lands_ends_with_refresh_required_before_the_change(): void
    {
        $this->liveEntries[self::ENTRY_DN] = $this->entryAt(
            self::ENTRY_DN,
            self::ENTRY_UUID,
        );
        $this->onSleep = function (): void {
            $this->bases = [];
            $this->append(
                self::ENTRY_DN,
                self::ENTRY_UUID,
            );
        };

        $this->drive($this->subject);

        self::assertSame(
            ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED,
            $this->doneCode(),
        );
        self::assertNull($this->firstSent(
            fn(LdapMessageResponse $m): bool => $m->getResponse() instanceof SearchResultEntry,
        ));
        self::assertNull($this->doneControl()?->getCookie());
    }

    public function test_a_reload_of_the_access_rules_ends_with_refresh_required(): void
    {
        $reloaded = false;
        $credentials = $this->createStub(CredentialWithholdingInterface::class);
        $credentials
            ->method('isAccessReloaded')
            ->willReturnCallback(static function () use (&$reloaded): bool {
                return $reloaded;
            });
        $this->onSleep = static function () use (&$reloaded): void {
            $reloaded = true;
        };

        $this->drive(
            $this->subject,
            credentials: $credentials,
        );

        self::assertSame(
            ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED,
            $this->doneCode(),
        );
        self::assertNull($this->doneControl()?->getCookie());
    }

    public function test_a_policy_changed_when_a_change_lands_ends_with_refresh_required_before_the_change(): void
    {
        $this->liveEntries[self::ENTRY_DN] = $this->entryAt(
            self::ENTRY_DN,
            self::ENTRY_UUID,
        );
        $credentials = $this->createStub(CredentialWithholdingInterface::class);
        $credentials
            ->method('isPolicyReplaced')
            ->willReturn(true);
        $this->onSleep = function (): void {
            $this->append(
                self::ENTRY_DN,
                self::ENTRY_UUID,
            );
        };

        $this->drive(
            $this->subject,
            credentials: $credentials,
        );

        self::assertSame(
            ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED,
            $this->doneCode(),
        );
        self::assertNull($this->firstSent(
            fn(LdapMessageResponse $m): bool => $m->getResponse() instanceof SearchResultEntry,
        ));
    }

    public function test_who_moved_in_the_groups_is_sent_after_the_poll_s_changes_and_the_stream_goes_on(): void
    {
        $this->liveEntries[self::ENTRY_DN] = $this->entryAt(
            self::ENTRY_DN,
            self::ENTRY_UUID,
        );
        $this->liveEntries[self::MOVED_DN] = $this->entryAt(
            self::MOVED_DN,
            self::MOVED_UUID,
        );
        $credentials = $this->credentials();
        $credentials
            ->expects(self::once())
            ->method('changedMembers')
            ->with(
                0,
                1,
            )
            ->willReturn([self::MOVED_UUID]);
        $this->appendThenCancel();

        $this->drive(
            $this->subject,
            credentials: $credentials,
        );

        self::assertSame(
            [
                [self::ENTRY_DN, SyncStateControl::STATE_ADD],
                [self::MOVED_DN, SyncStateControl::STATE_MODIFY],
                ResultCode::CANCELED,
            ],
            [
                ...$this->entriesAndStates(),
                $this->doneCode(),
            ],
        );
    }

    public function test_who_moved_in_the_groups_and_changed_in_the_poll_is_sent_once(): void
    {
        $this->liveEntries[self::ENTRY_DN] = $this->entryAt(
            self::ENTRY_DN,
            self::ENTRY_UUID,
        );
        $this->appendThenCancel();

        $this->drive(
            $this->subject,
            credentials: $this->credentialsMoving([self::ENTRY_UUID]),
        );

        self::assertSame(
            [[self::ENTRY_DN, SyncStateControl::STATE_ADD]],
            $this->entriesAndStates(),
        );
    }

    public function test_more_moved_in_the_groups_than_the_limit_ends_with_refresh_required(): void
    {
        $moved = [];

        for ($i = 0; $i <= 1000; $i++) {
            $moved[] = sprintf(
                'cccccccc-cccc-4ccc-8ccc-%012d',
                $i,
            );
        }
        $this->appendThenCancel();

        $this->drive(
            $this->subject,
            credentials: $this->credentialsMoving($moved),
        );

        self::assertSame(
            [ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED, []],
            [
                $this->doneCode(),
                $this->entriesAndStates(),
            ],
        );
    }

    public function test_a_group_that_stops_resolving_once_read_again_ends_with_refresh_required(): void
    {
        $order = [];
        $credentials = $this->credentials();
        $credentials
            ->method('changedMembers')
            ->willReturnCallback(static function () use (&$order): array {
                $order[] = 'members';

                return [];
            });
        $credentials
            ->method('isResolutionChanged')
            ->willReturnCallback(static function () use (&$order): bool {
                $order[] = 'resolution';

                return true;
            });
        $this->appendThenCancel();

        $this->drive(
            $this->subject,
            credentials: $credentials,
        );

        self::assertSame(
            [ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED, ['members', 'resolution']],
            [
                $this->doneCode(),
                $order,
            ],
        );
    }

    public function test_a_reload_while_the_groups_are_read_again_ends_with_refresh_required(): void
    {
        $order = [];
        $credentials = $this->credentials();
        $credentials
            ->method('changedMembers')
            ->willReturnCallback(static function () use (&$order): array {
                $order[] = 'members';

                return [];
            });
        $credentials
            ->method('isAccessReloaded')
            ->willReturnCallback(static function () use (&$order): bool {
                $order[] = 'reloaded';

                return in_array(
                    'members',
                    $order,
                    true,
                );
            });
        $this->appendThenCancel();

        $this->drive(
            $this->subject,
            credentials: $credentials,
        );

        self::assertSame(
            [ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED, ['reloaded', 'reloaded', 'members', 'reloaded']],
            [
                $this->doneCode(),
                $order,
            ],
        );
    }

    public function test_a_cancel_while_the_groups_are_read_again_ends_at_the_cookie_last_sent(): void
    {
        $credentials = $this->credentials();
        $credentials
            ->method('changedMembers')
            ->willReturnCallback(static function (
                int $afterSeq,
                int $throughSeq,
                OperationSignalInterface $signal,
            ): array {
                $signal->checkpoint(INF);

                return [];
            });
        $this->appendThenCancel();

        $this->drive(
            $this->subject,
            credentials: $credentials,
        );

        self::assertSame(
            [ResultCode::CANCELED, 0],
            [
                $this->doneCode(),
                SyncCookie::decode((string) $this->doneControl()?->getCookie())->seq,
            ],
        );
    }

    public function test_a_lapse_while_reading_group_changes_ends_with_refresh_required(): void
    {
        $credentials = $this->createStub(CredentialWithholdingInterface::class);
        $credentials
            ->method('changedMembers')
            ->willThrowException(new JournalLapsedException(0));
        $this->onSleep = function (): void {
            $this->append(
                self::ENTRY_DN,
                self::ENTRY_UUID,
            );
        };

        $this->drive(
            $this->subject,
            credentials: $credentials,
        );

        self::assertSame(
            ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED,
            $this->doneCode(),
        );
    }

    public function test_an_idle_stream_does_not_read_its_policy(): void
    {
        $credentials = $this->createMock(CredentialWithholdingInterface::class);
        $credentials
            ->expects(self::never())
            ->method('isPolicyReplaced');
        $this->onSleep = function (): void {
            $this->cancelSignals[] = $this->signal(new CancelRequest(5));
        };

        $this->drive(
            $this->subject,
            credentials: $credentials,
        );

        self::assertSame(
            ResultCode::CANCELED,
            $this->doneCode(),
        );
    }

    public function test_an_idle_stream_does_not_read_its_base(): void
    {
        $this->onSleep = function (): void {
            $this->cancelSignals[] = $this->signal(new CancelRequest(5));
        };

        $this->drive($this->subject);

        self::assertSame(
            ResultCode::CANCELED,
            $this->doneCode(),
        );
        self::assertSame(
            0,
            $this->baseReads,
        );
    }

    public function test_a_trim_past_the_consumer_position_ends_with_refresh_required(): void
    {
        $this->drive($this->streamerOver($this->journalAt(
            new JournalPosition(
                5,
                'a-token',
            ),
            retained: false,
        )));

        self::assertSame(
            ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED,
            $this->doneCode(),
        );
    }

    public function test_a_journal_whose_head_went_back_past_the_consumer_ends_with_refresh_required(): void
    {
        $this->drive(
            $this->streamerOver($this->journalAt(new JournalPosition(
                3,
                'restored-token',
            ))),
            new JournalPosition(
                5,
                'lost-token',
            ),
        );

        self::assertSame(
            ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED,
            $this->doneCode(),
        );
    }

    public function test_a_journal_that_gave_the_consumer_seq_to_another_change_ends_with_refresh_required(): void
    {
        $this->drive(
            $this->streamerOver($this->journalAt(new JournalPosition(
                5,
                'restored-token',
            ))),
            new JournalPosition(
                5,
                'lost-token',
            ),
        );

        self::assertSame(
            ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED,
            $this->doneCode(),
        );
    }

    public function test_a_consumer_at_the_head_is_only_sent_a_cookie(): void
    {
        $this->append(
            self::ENTRY_DN,
            self::ENTRY_UUID,
        );
        $this->cancelSignals = [$this->signal(new CancelRequest(5))];

        $this->drive(
            $this->subject,
            $this->journal->head(),
        );

        self::assertNull($this->firstSent(
            fn(LdapMessageResponse $m): bool => $m->getResponse() instanceof SearchResultEntry,
        ));
        self::assertNotNull($this->firstSent(
            fn(LdapMessageResponse $m): bool => $m->getResponse() instanceof SyncNewCookie,
        ));
    }

    public function test_a_journal_trimmed_while_changes_are_read_ends_the_stream_with_refresh_required(): void
    {
        foreach (['1', '2', '3'] as $n) {
            $dn = "cn=e{$n},dc=example,dc=com";
            $uuid = "aaaaaaaa-aaaa-4aaa-8aaa-00000000000{$n}";
            $this->liveEntries[$dn] = $this->entryAt(
                $dn,
                $uuid,
            );
            $this->append(
                $dn,
                $uuid,
            );
        }
        $this->onFind = fn() => $this->journal->prune(new RetentionPolicy(maxRecords: 1));

        $this->drive($this->subject);

        self::assertSame(
            [
                ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED,
                true,
                null,
            ],
            [
                $this->doneCode(),
                $this->doneControl()?->getRefreshDeletes(),
                $this->doneControl()?->getCookie(),
            ],
        );
    }

    public function test_a_cancel_read_during_a_burst_ends_it_at_the_cookie_last_sent_without_reading_on(): void
    {
        $this->appendThreeLiveEntries();
        $this->cancelSignals = [
            $this->signal(new CancelRequest(5)),
            $this->signal(new CancelRequest(5)),
        ];

        $this->drive($this->subject);

        self::assertSame(
            [
                ResultCode::CANCELED,
                0,
                1,
                1,
            ],
            [
                $this->doneCode(),
                SyncCookie::decode((string) $this->doneControl()?->getCookie())->seq,
                count($this->entriesSent()),
                count($this->cancelSignals),
            ],
        );
    }

    public function test_an_abandon_read_during_a_burst_ends_it_with_nothing_more_sent(): void
    {
        $this->appendThreeLiveEntries();
        $this->cancelSignals = [$this->signal(new AbandonRequest(5))];

        $this->drive($this->subject);

        self::assertSame(
            [
                null,
                1,
            ],
            [
                $this->firstSent(fn(LdapMessageResponse $m): bool => !$m->getResponse() instanceof SearchResultEntry),
                count($this->entriesSent()),
            ],
        );
    }

    public function test_the_keepalive_cookie_names_the_seq_sent_through_and_a_cancel_ends_at_it(): void
    {
        $this->liveEntries[self::ENTRY_DN] = $this->entryAt(
            self::ENTRY_DN,
            self::ENTRY_UUID,
        );
        $this->onSleep = function (): void {
            $this->append(
                self::ENTRY_DN,
                self::ENTRY_UUID,
            );
            $this->cancelSignals[] = $this->signal(new CancelRequest(5));
        };

        $this->drive($this->subject);

        $keepalives = array_values(array_filter(
            $this->sent,
            static fn(LdapMessageResponse $m): bool => $m->getResponse() instanceof SyncNewCookie,
        ));
        $last = end($keepalives);
        self::assertInstanceOf(
            LdapMessageResponse::class,
            $last,
        );
        $response = $last->getResponse();
        self::assertInstanceOf(
            SyncNewCookie::class,
            $response,
        );
        $cookie = (string) $response->getCookie();
        $decoded = SyncCookie::decode($cookie);

        self::assertSame(
            [
                1,
                true,
                $this->journal->generation(),
                SyncQueryFixture::CONTENT_KEY,
                $cookie,
            ],
            [
                $decoded->seq,
                $decoded->origin->equals(new ReplicaId(self::ORIGIN)),
                $decoded->generation,
                $decoded->content,
                $this->doneControl()?->getCookie(),
            ],
        );
    }

    /**
     * @param list<string> $moved Who the groups read again say moved.
     */
    private function credentialsMoving(array $moved): CredentialWithholdingInterface
    {
        $credentials = $this->credentials();
        $credentials
            ->method('changedMembers')
            ->willReturn($moved);

        return $credentials;
    }

    private function credentials(): CredentialWithholdingInterface&MockObject
    {
        $credentials = $this->createMock(CredentialWithholdingInterface::class);
        $credentials
            ->method('withheldFrom')
            ->willReturnArgument(0);

        return $credentials;
    }

    private function appendThenCancel(): void
    {
        $this->onSleep = function (): void {
            $this->append(
                self::ENTRY_DN,
                self::ENTRY_UUID,
            );
            $this->cancelSignals[] = $this->signal(new CancelRequest(5));
        };
    }

    /**
     * @return list<array{string, ?int}>
     */
    private function entriesAndStates(): array
    {
        $sent = [];

        foreach ($this->entriesSent() as $message) {
            $response = $message->getResponse();
            self::assertInstanceOf(
                SearchResultEntry::class,
                $response,
            );
            $sent[] = [
                $response->getEntry()->getDn()->toString(),
                $message->controls()->getByClass(SyncStateControl::class)?->getState(),
            ];
        }

        return $sent;
    }

    private function appendThreeLiveEntries(): void
    {
        foreach (['1', '2', '3'] as $n) {
            $dn = "cn=e{$n},dc=example,dc=com";
            $uuid = "aaaaaaaa-aaaa-4aaa-8aaa-00000000000{$n}";
            $this->liveEntries[$dn] = $this->entryAt(
                $dn,
                $uuid,
            );
            $this->append(
                $dn,
                $uuid,
            );
        }
    }

    /**
     * @return list<LdapMessageResponse>
     */
    private function entriesSent(): array
    {
        return array_values(array_filter(
            $this->sent,
            static fn(LdapMessageResponse $m): bool => $m->getResponse() instanceof SearchResultEntry,
        ));
    }

    private function streamerOver(ChangeStream $stream): SyncPersistStreamer
    {
        $accessControl = $this->createStub(AccessControlInterface::class);
        $accessControl
            ->method('isEntryVisible')
            ->willReturn(true);
        $filterEvaluator = $this->createStub(FilterEvaluatorInterface::class);
        $filterEvaluator
            ->method('evaluate')
            ->willReturn(true);
        $standings = $this->createStub(SessionStandingInterface::class);
        $standings
            ->method('standingOf')
            ->willReturnCallback(fn(): SessionStanding => $this->standing);
        $standings
            ->method('proxiedStandingOf')
            ->willReturnCallback(fn(): SessionStanding => $this->proxiedStanding);

        return new SyncPersistStreamer(
            changes: new SyncChanges(
                entries: $this->entries,
                projector: new SyncResultProjector(
                    accessControl: $accessControl,
                    filterEvaluator: $filterEvaluator,
                    linkedLeaves: $this->fromContainer(LinkedLeafWitness::class),
                ),
                stream: $stream,
                linked: $this->fromContainer(LinkedAttributes::class),
            ),
            checkpoints: new SyncCheckpoints($stream),
            poll: new PollInterval(
                new CallbackSleeper(fn() => ($this->onSleep)()),
                0.0,
            ),
            bases: new SyncBaseLocator(
                $this->entries,
                new AliasResolver($this->entries),
                new EntryLocator(
                    $this->entries,
                    $this->fromContainer(NamingContextRegistry::class),
                ),
            ),
            standings: $standings,
        );
    }

    /**
     * A journal at the head given, that recognizes no other position.
     */
    private function journalAt(
        JournalPosition $head,
        bool $retained = true,
    ): ChangeStream {
        $journal = $this->createMock(ChangeJournalInterface::class);
        $journal
            ->method('head')
            ->willReturn($head);
        $journal
            ->method('retainsSince')
            ->willReturn($retained);
        $journal
            ->method('recognizes')
            ->willReturnCallback(fn(JournalPosition $position): bool => $position->equals($head));
        $journal
            ->method('origin')
            ->willReturn(new ReplicaId(self::ORIGIN));

        return new ChangeStream($journal);
    }

    /**
     * Drives the persist generator through the writer, which polls the queue and feeds the cancellation token.
     */
    private function drive(
        SyncPersistStreamer $subject,
        JournalPosition $start = new JournalPosition(
            0,
            '',
        ),
        CredentialWithholdingInterface $credentials = new NoCredentialWithholding(),
        bool $isProxied = false,
    ): void {
        $cancellation = new Cancellation();
        $stream = ResponseStream::streaming(
            $subject->stream(
                $start,
                SyncQueryFixture::faithful(
                    ChangeScope::wholeSubtree(new Dn(self::BASE)),
                    SyncBase::anchoredAt(
                        new Dn(self::BASE),
                        false,
                        $this->entryAt(
                            self::BASE,
                            self::BASE_UUID,
                        ),
                    ),
                    $this->request(),
                    $this->token,
                    5,
                    cancellation: $cancellation,
                    credentials: $credentials,
                    isProxied: $isProxied,
                ),
            ),
            fn(): OperationOutcomeResult => OperationOutcomeResult::succeeded(),
            new QueueWriterConfig(
                signalInterval: 1,
                flushPerMessage: true,
                persistent: true,
            ),
            $cancellation,
        );

        (new ResponseWriter(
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
            $stream,
            5,
        );
    }

    private function request(): SearchRequest
    {
        return (new SearchRequest(Filters::present('objectClass')))
            ->base(self::BASE)
            ->useSubtreeScope();
    }

    private function doneControl(): ?SyncDoneControl
    {
        return $this->firstSent(fn(LdapMessageResponse $m): bool => $m->getResponse() instanceof SearchResultDone)
            ?->controls()
            ->getByClass(SyncDoneControl::class);
    }

    private function doneCode(): ?int
    {
        $done = $this->firstSent(fn(LdapMessageResponse $m): bool => $m->getResponse() instanceof SearchResultDone);
        $response = $done?->getResponse();

        return $response instanceof SearchResultDone
            ? $response->getResultCode()
            : null;
    }

    private function signal(RequestInterface $request): LdapMessageRequest
    {
        return new LdapMessageRequest(
            9,
            $request,
        );
    }

    private function firstSent(callable $predicate): ?LdapMessageResponse
    {
        foreach ($this->sent as $message) {
            if ($predicate($message)) {
                return $message;
            }
        }

        return null;
    }

    private function append(
        string $dn,
        string $uuid,
    ): void {
        $this->journal->append(new PendingChange(
            changeType: ChangeType::Add,
            dn: new Dn($dn),
            entryUuid: $uuid,
            authzId: AuthzId::anonymous(),
        ));
    }

    private function entryAt(
        string $dn,
        string $uuid,
    ): Entry {
        return Entry::create(
            $dn,
            [
                'cn' => 'new',
                'entryUUID' => $uuid,
            ],
        );
    }
}
