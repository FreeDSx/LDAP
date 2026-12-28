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
use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\Sync\SyncRequestControl;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\CancelRequestException;
use FreeDSx\Ldap\Exception\NoticeOfDisconnectException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Response\IntermediateResponse;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncNewCookie;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncRefreshPresent;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Sync\Result\SyncEntryResult;
use FreeDSx\Ldap\Sync\Result\SyncIdSetResult;
use FreeDSx\Ldap\Sync\Session;
use FreeDSx\Ldap\Sync\SyncRepl;
use PHPUnit\Framework\Attributes\DataProvider;
use RuntimeException;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\RawClientQueueTrait;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\Sync\PersistDeletionLog;
use Tests\Support\FreeDSx\Ldap\TestWorker;

/**
 * Shared end-to-end RFC 4533 refreshAndPersist coverage.
 */
abstract class SyncReplPersistTestCase extends ServerTestCase
{
    use RawClientQueueTrait;

    protected const SEED_LDIF = __DIR__ . '/../../resources/seed/sync-seed.ldif';

    private const LISTEN_READ_TIMEOUT = 20;

    /**
     * The provider's keepalives keep any read from idling out, which leaves this the bound on a listen.
     */
    private const LISTEN_DEADLINE_SECONDS = 30;

    /**
     * Bounds how many results a listen reads while it waits for the one it expects.
     */
    private const MAX_PERSIST_RESULTS = 5;

    private const IDSET_CONTAINER = 'ou=idset,dc=foo,dc=bar';

    /**
     * Hidden from cn=user and from every read-only node.
     */
    private const HIDDEN_CONTAINER = 'ou=hidden,dc=foo,dc=bar';

    private const NODE_DN = 'cn=edge1,' . ConfigDn::Nodes->value;

    private const NODE_PASSWORD = 'a-node-secret-long-enough-for-a-node';

    /**
     * The first cookie change after this entry's add means every deletion journaled before it was sent.
     */
    private const IDSET_MARKER = 'cn=idset-marker,dc=foo,dc=bar';

    /**
     * The marker and a deletion for each entry, with room to spare before giving up.
     */
    private const MAX_IDSET_PERSIST_RESULTS = 20;

    private const WATCHED_CONTAINER = 'ou=watched,dc=foo,dc=bar';

    private const MOVED_CONTAINER = 'ou=moved,dc=foo,dc=bar';

    private const WATCHED = 'cn=watched,ou=watched,dc=foo,dc=bar';

    private const WATCHED_OTHER = 'cn=other,ou=watched,dc=foo,dc=bar';

    private const WATCHED_ALIAS = 'cn=watched-alias,ou=watched,dc=foo,dc=bar';

    private const PERSIST_ACCOUNT = 'cn=user,dc=foo,dc=bar';

    private const PERSIST_ACCOUNT_RENAMED = 'cn=renamed-user,dc=foo,dc=bar';

    private const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

    private const PROXIED_PERSON = 'cn=alice,ou=people,dc=foo,dc=bar';

    private const PROXIED_PERSON_MOVED = 'cn=alice,dc=foo,dc=bar';

    /**
     * Whether signals were handled asynchronously before a listen deadline was armed, or null when none was.
     */
    private ?bool $asyncSignals = null;

    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        parent::setUp();
    }

    public function tearDown(): void
    {
        if ($this->asyncSignals !== null) {
            pcntl_alarm(0);
            pcntl_signal(
                SIGALRM,
                SIG_DFL,
            );
            pcntl_async_signals($this->asyncSignals);
        }

        parent::tearDown();
    }

    public function testListenReceivesAnAddMadeDuringThePersistPhase(): void
    {
        $dn = 'cn=persist-add,dc=foo,dc=bar';
        $cookies = [];
        $seenRefresh = false;
        $result = null;
        $wrote = false;

        $syncRepl = $this->boundSync();
        $syncRepl->useCookieHandler(function (string $cookie) use (&$cookies): void {
            $cookies[] = $cookie;
        });

        $this->armListenDeadline();
        $syncRepl->listen(function (SyncEntryResult $entry, Session $session) use (&$seenRefresh, &$result, &$wrote, $dn): void {
            if (!$session->isRefreshComplete()) {
                $seenRefresh = true;

                if (!$wrote) {
                    $wrote = true;
                    $this->onAnotherConnection(fn(LdapClient $w) => $w->create(Entry::fromArray(
                        $dn,
                        [
                            'cn' => 'persist-add',
                            'sn' => 'Added',
                            'objectClass' => 'inetOrgPerson',
                        ],
                    )));
                }

                return;
            }

            $result = $entry;

            throw new CancelRequestException();
        });

        self::assertTrue($seenRefresh);
        self::assertInstanceOf(
            SyncEntryResult::class,
            $result,
        );
        self::assertTrue(
            $result->isAdd(),
            'The persisted change is delivered as an add state.',
        );
        self::assertSame(
            $dn,
            strtolower($result->getEntry()->getDn()->toString()),
        );
        self::assertNotEmpty(
            $cookies,
            'The refresh boundary and persist phase advance the cookie via SyncInfo messages.',
        );
    }

    public function testPersistDeliversAnAddWithoutWhatTheIdentityCannotRead(): void
    {
        $dn = 'cn=persist-secret,dc=foo,dc=bar';
        $result = null;
        $wrote = false;

        $this->armListenDeadline();
        $this->boundSync()->listen(function (
            SyncEntryResult $entry,
            Session $session,
        ) use (
            &$result,
            &$wrote,
            $dn,
        ): void {
            if (!$session->isRefreshComplete()) {
                if (!$wrote) {
                    $wrote = true;
                    $this->onAnotherConnection(fn(LdapClient $w) => $w->create(Entry::fromArray(
                        $dn,
                        [
                            'cn' => 'persist-secret',
                            'sn' => 'Secret',
                            'objectClass' => 'inetOrgPerson',
                            'userPassword' => 'a-secret-password',
                        ],
                    )));
                }

                return;
            }

            $result = $entry;

            throw new CancelRequestException();
        });

        self::assertInstanceOf(
            SyncEntryResult::class,
            $result,
        );
        self::assertSame(
            $dn,
            strtolower($result->getEntry()->getDn()->toString()),
        );
        self::assertNotNull($result->getEntry()->get('sn'));
        self::assertNull($result->getEntry()->get('userPassword'));
    }

    public function testASecondCancelForAPersistSearchIsAnswered(): void
    {
        $queue = $this->rawQueue(timeoutRead: 5);

        try {
            $queue->sendMessage(new LdapMessageRequest(
                1,
                Operations::bind(
                    'cn=user,dc=foo,dc=bar',
                    '12345',
                ),
            ));
            $queue->getMessage(1);

            $queue->sendMessage(new LdapMessageRequest(
                2,
                Operations::search(Filters::present('objectClass'))
                    ->base('dc=foo,dc=bar')
                    ->useSubtreeScope(),
                new SyncRequestControl(SyncRequestControl::MODE_REFRESH_AND_PERSIST),
            ));
            do {
                $message = $queue->getMessage(2);
            } while (!$message->getResponse() instanceof IntermediateResponse);

            $queue->sendMessage(
                new LdapMessageRequest(
                    3,
                    Operations::cancel(2),
                ),
                new LdapMessageRequest(
                    4,
                    Operations::cancel(2),
                ),
            );

            self::assertSame(
                [
                    3 => ResultCode::SUCCESS,
                    4 => ResultCode::NO_SUCH_OPERATION,
                ],
                $this->resultCodesFor(
                    $queue,
                    3,
                    4,
                ),
            );
        } finally {
            $queue->close();
        }
    }

    public function testRequestsSentDuringAPersistSearchAreRefusedWithAnOperationsError(): void
    {
        $queue = $this->rawQueue(timeoutRead: 5);

        try {
            $queue->sendMessage(new LdapMessageRequest(
                1,
                Operations::bind(
                    'cn=user,dc=foo,dc=bar',
                    '12345',
                ),
            ));
            $queue->getMessage(1);

            $queue->sendMessage(new LdapMessageRequest(
                2,
                Operations::search(Filters::present('objectClass'))
                    ->base('dc=foo,dc=bar')
                    ->useSubtreeScope(),
                new SyncRequestControl(SyncRequestControl::MODE_REFRESH_AND_PERSIST),
            ));
            do {
                $message = $queue->getMessage(2);
            } while (!$message->getResponse() instanceof IntermediateResponse);

            $queue->sendMessage(
                new LdapMessageRequest(
                    3,
                    Operations::whoami(),
                ),
                new LdapMessageRequest(
                    4,
                    new ExtendedRequest(ExtendedRequest::OID_START_TLS),
                ),
                new LdapMessageRequest(
                    5,
                    Operations::bind(
                        'cn=user,dc=foo,dc=bar',
                        '12345',
                    ),
                ),
            );

            self::assertSame(
                [
                    3 => ResultCode::OPERATIONS_ERROR,
                    4 => ResultCode::OPERATIONS_ERROR,
                    5 => ResultCode::OPERATIONS_ERROR,
                ],
                $this->resultCodesFor(
                    $queue,
                    3,
                    4,
                    5,
                ),
            );

            $queue->sendMessage(new LdapMessageRequest(
                6,
                Operations::cancel(2),
            ));

            self::assertSame(
                [
                    2 => ResultCode::CANCELED,
                    6 => ResultCode::SUCCESS,
                ],
                $this->resultCodesFor(
                    $queue,
                    2,
                    6,
                ),
            );

            $queue->sendMessage(new LdapMessageRequest(
                7,
                Operations::whoami(),
            ));

            self::assertSame(
                [7 => ResultCode::SUCCESS],
                $this->resultCodesFor(
                    $queue,
                    7,
                ),
            );
        } finally {
            $queue->close();
        }
    }

    public function testPersistDeliversADeletion(): void
    {
        $dn = 'cn=persist-delete,dc=foo,dc=bar';
        $result = null;
        $wrote = false;
        $seen = 0;

        $syncRepl = $this->boundSync();

        $this->armListenDeadline();
        $syncRepl->listen(function (SyncEntryResult $entry, Session $session) use (&$result, &$wrote, &$seen, $dn): void {
            if (!$session->isRefreshComplete()) {
                if (!$wrote) {
                    $wrote = true;
                    // Add then delete the same entry after the refresh boundary.
                    $this->onAnotherConnection(function (LdapClient $w) use ($dn): void {
                        $w->create(Entry::fromArray(
                            $dn,
                            [
                                'cn' => 'persist-delete',
                                'sn' => 'Doomed',
                                'objectClass' => 'inetOrgPerson',
                            ],
                        ));
                        $w->delete($dn);
                    });
                }

                return;
            }

            $result = $entry;
            $seen++;

            // A poll landing between the two writes reports them separately, so the removal can arrive second.
            if ($entry->isDelete() || $seen >= self::MAX_PERSIST_RESULTS) {
                throw new CancelRequestException();
            }
        });

        self::assertInstanceOf(
            SyncEntryResult::class,
            $result,
        );
        self::assertTrue(
            $result->isDelete(),
            'A removal is delivered with the delete sync state.',
        );
        self::assertSame(
            $dn,
            strtolower($result->getEntry()->getDn()->toString()),
        );
    }

    public function testPersistDeliversAModifyForAnEntryThatStillMatchesAMemberOfFilter(): void
    {
        $member = 'cn=persist-member,dc=foo,dc=bar';
        $group = 'cn=persist-group,dc=foo,dc=bar';
        $result = null;
        $wrote = false;

        $this->onAnotherConnection(static function (LdapClient $w) use ($member, $group): void {
            $w->create(Entry::fromArray(
                $member,
                [
                    'cn' => 'persist-member',
                    'sn' => 'Member',
                    'objectClass' => 'inetOrgPerson',
                ],
            ));
            $w->create(Entry::fromArray(
                $group,
                [
                    'cn' => 'persist-group',
                    'member' => $member,
                    'objectClass' => 'groupOfNames',
                ],
            ));
        });

        $syncRepl = $this->boundSync(Filters::equal(
            'memberOf',
            $group,
        ));

        $this->armListenDeadline();
        $syncRepl->listen(function (SyncEntryResult $entry, Session $session) use (&$result, &$wrote, $member): void {
            if (!$session->isRefreshComplete()) {
                if (!$wrote) {
                    $wrote = true;
                    $this->onAnotherConnection(fn(LdapClient $w) => $w->sendAndReceive(Operations::modify(
                        $member,
                        Change::replace(
                            'description',
                            'changed',
                        ),
                    )));
                }

                return;
            }

            $result = $entry;

            throw new CancelRequestException();
        });

        self::assertInstanceOf(
            SyncEntryResult::class,
            $result,
        );
        self::assertTrue(
            $result->isModify(),
            'A change that leaves the entry in the group is delivered as a modify, not a delete.',
        );
        self::assertSame(
            $member,
            strtolower($result->getEntry()->getDn()->toString()),
        );
    }

    /**
     * RFC 4533 §3.4.2 asks for multiple delete entries to be coalesced into a syncIdSet.
     */
    public function testPersistCoalescesMultipleDeletionsIntoAnIdSet(): void
    {
        $log = new PersistDeletionLog(self::IDSET_MARKER);
        $wrote = false;
        $seen = 0;
        $this->onAnotherConnection(fn(LdapClient $writer) => $log->useNames($this->createASubtree($writer)));

        $syncRepl = $this->boundSync();
        $syncRepl->useIdSetHandler($log->recordSet(...));
        $syncRepl->useCookieHandler(static function () use ($log): void {
            if ($log->isMarked()) {
                throw new CancelRequestException();
            }
        });

        $this->armListenDeadline();
        $syncRepl->listen(function (SyncEntryResult $entry, Session $session) use ($log, &$wrote, &$seen): void {
            if (!$session->isRefreshComplete()) {
                if (!$wrote) {
                    $wrote = true;
                    $this->onAnotherConnection($this->subtreeDeleteThenMarkIt(...));
                }

                return;
            }

            $log->recordEntry($entry);
            if (++$seen >= self::MAX_IDSET_PERSIST_RESULTS) {
                throw new CancelRequestException();
            }
        });
        $this->onAnotherConnection(static fn(LdapClient $w) => $w->delete(self::IDSET_MARKER));

        self::assertEqualsCanonicalizing(
            $log->expectedNames(),
            $log->deletedNames(),
            'Every removed entry is reported deleted. ' . $log->summary(),
        );
        self::assertInstanceOf(
            SyncIdSetResult::class,
            $log->firstSet(),
            'Several deletions in one journal window are delivered as a single syncIdSet. ' . $log->summary(),
        );
        self::assertTrue($log->firstSet()->isDeleted());
        self::assertCount(
            4,
            $log->firstSet(),
            $log->summary(),
        );
    }

    public function testListenResumesFromACookieWithAnIncrementalRefresh(): void
    {
        $dn = 'cn=persist-resume,dc=foo,dc=bar';

        // A cookieless poll gives us the current position, then a change is made past it.
        $cookie = $this->currentCookie();
        $this->onAnotherConnection(fn(LdapClient $w) => $w->create(Entry::fromArray(
            $dn,
            [
                'cn' => 'persist-resume',
                'sn' => 'Resumed',
                'objectClass' => 'inetOrgPerson',
            ],
        )));

        $seen = null;

        $syncRepl = $this->boundSync();
        $syncRepl->useCookie($cookie);

        $this->armListenDeadline();
        // Resuming from the cookie makes the refresh phase incremental (a SyncRefreshDelete boundary)
        $syncRepl->listen(function (SyncEntryResult $entry) use (&$seen): void {
            $seen = strtolower($entry->getEntry()->getDn()->toString());

            throw new CancelRequestException();
        });

        self::assertSame(
            $dn,
            $seen,
        );
    }

    public function testARefreshOverTheSizeLimitDoesNotEnterThePersistStage(): void
    {
        $syncRepl = $this->boundSync();
        $syncRepl->request()->sizeLimit(1);
        $syncRepl->useRefreshDoneHandler(static function (): never {
            throw new CancelRequestException();
        });

        $this->armListenDeadline();
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::SIZE_LIMIT_EXCEEDED);

        $syncRepl->listen();
    }

    public function testTheRefreshLimitsDoNotApplyToTheChangesOfThePersistStage(): void
    {
        $dn = 'cn=carol,ou=people,dc=foo,dc=bar';
        $syncRepl = $this->boundSync();
        $syncRepl->request()
            ->base($dn)
            ->useBaseScope()
            ->sizeLimit(1)
            ->timeLimit(1);
        $syncRepl->useRefreshDoneHandler(function () use ($dn): void {
            usleep(1_250_000);
            $this->onAnotherConnection(static fn(LdapClient $w) => $w->sendAndReceive(Operations::modify(
                $dn,
                Change::replace(
                    'description',
                    'persisted',
                ),
            )));
        });
        $persisted = null;

        $this->armListenDeadline();
        $syncRepl->listen(static function (
            SyncEntryResult $entry,
            Session $session,
        ) use (&$persisted): void {
            if (!$session->isRefreshComplete()) {
                return;
            }
            $persisted = $entry;

            throw new CancelRequestException();
        });

        self::assertInstanceOf(
            SyncEntryResult::class,
            $persisted,
        );
        self::assertTrue($persisted->isModify());
    }

    /**
     * @param callable(LdapClient): mixed $cutOff
     */
    #[DataProvider('nodeCutOffProvider')]
    public function testListenEndsOnceTheNodeItBoundAsIsCutOff(callable $cutOff): void
    {
        $this->asManager(static fn(LdapClient $manager) => $manager->create(NodeFixture::registration(
            self::NODE_DN,
            self::NODE_PASSWORD,
        )));
        $client = $this->listenClient();
        $client->bind(
            self::NODE_DN,
            self::NODE_PASSWORD,
        );
        $syncRepl = $client->syncRepl();
        $syncRepl->request()
            ->base('dc=foo,dc=bar')
            ->useSubtreeScope();
        $cut = false;

        $this->armListenDeadline();
        try {
            $syncRepl->listen(function () use (&$cut, $cutOff): void {
                if ($cut) {
                    return;
                }
                $cut = true;
                $this->asManager($cutOff);
            });
            self::fail('The listen should have ended with an error.');
        } catch (NoticeOfDisconnectException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        } finally {
            $this->asManager(static fn(LdapClient $manager) => $manager->read(self::NODE_DN) === null
                ? null
                : $manager->delete(self::NODE_DN));
        }
    }

    /**
     * @return iterable<string, array{callable(LdapClient): mixed}>
     */
    public static function nodeCutOffProvider(): iterable
    {
        yield 'removed' => [static fn(LdapClient $manager) => $manager->delete(self::NODE_DN)];
        yield 'disabled' => [static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            self::NODE_DN,
            Change::replace(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
            ),
        ))];
    }

    public function testListenOnTheSharedConfigurationAsAReadOnlyNodeGetsANewNodeWithoutItsPassword(): void
    {
        $other = 'cn=edge2,' . ConfigDn::Nodes->value;
        $this->asManager(static fn(LdapClient $manager) => $manager->create(NodeFixture::registration(
            self::NODE_DN,
            self::NODE_PASSWORD,
        )));
        $client = $this->listenClient();
        $client->bind(
            self::NODE_DN,
            self::NODE_PASSWORD,
        );
        $syncRepl = $client->syncRepl();
        $syncRepl->request()
            ->base(ConfigDn::Shared->value)
            ->useSubtreeScope();
        $seen = null;
        $wrote = false;

        $this->armListenDeadline();
        try {
            $syncRepl->listen(function (SyncEntryResult $entry) use (&$seen, &$wrote, $other): void {
                if (!$wrote) {
                    $wrote = true;
                    $this->asManager(static fn(LdapClient $manager) => $manager->create(NodeFixture::registration(
                        $other,
                        self::NODE_PASSWORD,
                    )));
                }

                if (strtolower($entry->getEntry()->getDn()->toString()) === $other) {
                    $seen = $entry;

                    throw new CancelRequestException();
                }
            });
        } finally {
            $this->asManager(static function (LdapClient $manager) use ($other): void {
                $manager->delete($other);
                $manager->delete(self::NODE_DN);
            });
        }

        self::assertFalse($seen?->getEntry()->has('userPassword'));
    }

    public function testListenFromTheRootAsANodeReceivesNoServerConfiguration(): void
    {
        $other = 'cn=edge2,' . ConfigDn::Nodes->value;
        $marker = 'cn=config-marker,dc=foo,dc=bar';
        $this->asManager(static fn(LdapClient $manager) => $manager->create(NodeFixture::registration(
            self::NODE_DN,
            self::NODE_PASSWORD,
        )));
        $client = $this->listenClient();
        $client->bind(
            self::NODE_DN,
            self::NODE_PASSWORD,
        );
        $syncRepl = $client->syncRepl();
        $syncRepl->request()
            ->base('')
            ->useSubtreeScope();
        $entryDNs = [];
        $wrote = false;

        $this->armListenDeadline();
        try {
            $syncRepl->listen(function (SyncEntryResult $entry) use (&$entryDNs, &$wrote, $other, $marker): void {
                $dn = strtolower($entry->getEntry()->getDn()->toString());
                $entryDNs[] = $dn;

                if (!$wrote) {
                    $wrote = true;
                    $this->asManager(static fn(LdapClient $manager) => $manager->create(NodeFixture::registration(
                        $other,
                        self::NODE_PASSWORD,
                    )));
                    $this->onAnotherConnection(static fn(LdapClient $w) => $w->create(Entry::fromArray(
                        $marker,
                        [
                            'cn' => 'config-marker',
                            'sn' => 'Marker',
                            'objectClass' => 'inetOrgPerson',
                        ],
                    )));
                }

                if ($dn === $marker) {
                    throw new CancelRequestException();
                }
            });
        } finally {
            $this->asManager(static function (LdapClient $manager) use ($other): void {
                $manager->delete(self::NODE_DN);
                $manager->delete($other);
            });
            $this->onAnotherConnection(static fn(LdapClient $w) => $w->delete($marker));
        }

        self::assertContains(
            $marker,
            $entryDNs,
        );
        self::assertSame(
            [],
            array_values(array_filter(
                $entryDNs,
                static fn(string $dn): bool => str_ends_with(
                    $dn,
                    ConfigDn::Root->value,
                ),
            )),
        );
    }

    public function testOnlyANodesRefreshIsRefusedWhenEveryEntryItFoundIsHidden(): void
    {
        $this->asManager(static fn(LdapClient $manager) => $manager->create(NodeFixture::registration(
            self::NODE_DN,
            self::NODE_PASSWORD,
        )));
        $this->onAnotherConnection(static fn(LdapClient $w) => $w->create(Entry::fromArray(
            self::HIDDEN_CONTAINER,
            [
                'ou' => 'hidden',
                'objectClass' => 'organizationalUnit',
            ],
        )));
        $hidden = Filters::equal(
            'ou',
            'hidden',
        );
        $noMatch = Filters::equal(
            'ou',
            'no-such-unit',
        );

        try {
            $results = [
                'a node, all hidden' => $this->refreshResultOf(
                    self::NODE_DN,
                    self::NODE_PASSWORD,
                    $hidden,
                ),
                'a listening node, all hidden' => $this->refreshResultOf(
                    self::NODE_DN,
                    self::NODE_PASSWORD,
                    $hidden,
                    isListening: true,
                ),
                'a node, some hidden' => $this->refreshResultOf(
                    self::NODE_DN,
                    self::NODE_PASSWORD,
                    Filters::present('ou'),
                ),
                'a node, none found' => $this->refreshResultOf(
                    self::NODE_DN,
                    self::NODE_PASSWORD,
                    $noMatch,
                ),
                'a user, all hidden' => $this->refreshResultOf(
                    'cn=user,dc=foo,dc=bar',
                    '12345',
                    $hidden,
                ),
            ];
        } finally {
            $this->asManager(static fn(LdapClient $manager) => $manager->delete(self::NODE_DN));
            $this->onAnotherConnection(static fn(LdapClient $w) => $w->delete(self::HIDDEN_CONTAINER));
        }

        self::assertSame(
            [
                'a node, all hidden' => ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                'a listening node, all hidden' => ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                'a node, some hidden' => ResultCode::SUCCESS,
                'a node, none found' => ResultCode::SUCCESS,
                'a user, all hidden' => ResultCode::SUCCESS,
            ],
            $results,
        );
    }

    public function testAPersistEndsWithRefreshRequiredWhenItsBaseIsDeleted(): void
    {
        $this->assertBaseChangeEndsThePersist(
            Operations::read(self::WATCHED),
            static fn(LdapClient $writer) => $writer->delete(self::WATCHED),
        );
    }

    public function testAPersistEndsWithRefreshRequiredWhenItsBaseIsRenamed(): void
    {
        $this->assertBaseChangeEndsThePersist(
            Operations::read(self::WATCHED),
            static fn(LdapClient $writer) => $writer->rename(
                self::WATCHED,
                'cn=renamed',
            ),
        );
    }

    public function testAPersistEndsWithRefreshRequiredWhenItsBaseIsMovedByARenameOfItsParent(): void
    {
        $this->assertBaseChangeEndsThePersist(
            Operations::read(self::WATCHED),
            static fn(LdapClient $writer) => $writer->rename(
                self::WATCHED_CONTAINER,
                'ou=moved',
            ),
        );
    }

    public function testAPersistEndsWithRefreshRequiredWhenTheAliasItsBaseWasFoundThroughIsRetargeted(): void
    {
        $this->assertBaseChangeEndsThePersist(
            Operations::read(self::WATCHED_ALIAS)->setDereferenceAliases(SearchRequest::DEREF_FINDING_BASE_OBJECT),
            static fn(LdapClient $writer) => $writer->sendAndReceive(Operations::modify(
                self::WATCHED_ALIAS,
                Change::replace(
                    'aliasedObjectName',
                    self::WATCHED_OTHER,
                ),
            )),
        );
    }

    public function testAPersistOfAnAccountDisabledDuringItEndsTheSession(): void
    {
        $this->expectException(NoticeOfDisconnectException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->persistAsAccountAcrossAWrite(static fn(LdapClient $writer) => $writer->sendAndReceive(Operations::modify(
            self::PERSIST_ACCOUNT,
            Change::replace(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
            ),
        )));
    }

    public function testAProxiedPersistIsEndedOnceTheAccountTheSessionBoundAsIsDisabled(): void
    {
        $changed = false;
        $this->expectException(NoticeOfDisconnectException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        try {
            $this->onAnotherConnection($this->createWatchedSubtree(...));
            $client = $this->listenClient();
            $client->bind(
                self::ADMIN_DN,
                '12345',
            );
            $request = Operations::read(self::WATCHED);
            $request->useIntermediateResponseHandler($this->changeBaseAfterRefresh(
                static fn(LdapClient $writer) => $writer->sendAndReceive(Operations::modify(
                    self::ADMIN_DN,
                    Change::replace(
                        PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                        PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
                    ),
                )),
                $changed,
            ));

            $this->armListenDeadline();
            $this->persistUntilItEnds(
                $client,
                $request,
                Controls::proxyAuthorization(AuthzId::fromString('dn:' . self::PERSIST_ACCOUNT)),
            );
        } finally {
            $manager = $this->buildClient('tcp');
            $manager->bind(
                AuthOptionGroup::MANAGER_DN,
                AuthOptionGroup::MANAGER_PASSWORD,
            );
            $manager->sendAndReceive(Operations::modify(
                self::ADMIN_DN,
                Change::reset(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
            ));
            $this->onAnotherConnection($this->removeWatchedSubtree(...));
        }
    }

    public function testAPersistProxiedAsAnAccountDisabledDuringItIsRefusedWhileTheSessionStaysBound(): void
    {
        $changed = false;

        try {
            $this->onAnotherConnection($this->createWatchedSubtree(...));
            $client = $this->listenClient();
            $client->bind(
                self::ADMIN_DN,
                '12345',
            );
            $request = Operations::read(self::WATCHED);
            $request->useIntermediateResponseHandler($this->changeBaseAfterRefresh(
                static fn(LdapClient $writer) => $writer->sendAndReceive(Operations::modify(
                    self::PERSIST_ACCOUNT,
                    Change::replace(
                        PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                        PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
                    ),
                )),
                $changed,
            ));

            $this->armListenDeadline();
            self::assertSame(
                [ResultCode::AUTHORIZATION_DENIED, 'dn:' . self::ADMIN_DN],
                [
                    $this->persistUntilItEnds(
                        $client,
                        $request,
                        Controls::proxyAuthorization(AuthzId::fromString('dn:' . self::PERSIST_ACCOUNT)),
                    ),
                    $client->whoami(),
                ],
            );
        } finally {
            $this->onAnotherConnection(static fn(LdapClient $writer) => $writer->sendAndReceive(Operations::modify(
                self::PERSIST_ACCOUNT,
                Change::reset(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
            )));
            $this->onAnotherConnection($this->removeWatchedSubtree(...));
        }
        self::assertTrue($changed);
    }

    public function testAPersistProxiedAsAnIdentityMovedOutOfItsGrantIsRefusedWhileTheSessionStaysBound(): void
    {
        $changed = false;

        try {
            $this->onAnotherConnection($this->createWatchedSubtree(...));
            $client = $this->listenClient();
            $client->bind(
                self::PERSIST_ACCOUNT,
                '12345',
            );
            $request = Operations::read(self::WATCHED);
            $request->useIntermediateResponseHandler($this->changeBaseAfterRefresh(
                static fn(LdapClient $writer) => $writer->sendAndReceive(Operations::move(
                    self::PROXIED_PERSON,
                    'dc=foo,dc=bar',
                )),
                $changed,
            ));

            $this->armListenDeadline();
            self::assertSame(
                [ResultCode::AUTHORIZATION_DENIED, 'dn:' . self::PERSIST_ACCOUNT],
                [
                    $this->persistUntilItEnds(
                        $client,
                        $request,
                        Controls::proxyAuthorization(AuthzId::fromString('dn:' . self::PROXIED_PERSON)),
                    ),
                    $client->whoami(),
                ],
            );
        } finally {
            $this->onAnotherConnection(static function (LdapClient $writer): void {
                if ($writer->read(self::PROXIED_PERSON_MOVED) !== null) {
                    $writer->sendAndReceive(Operations::move(
                        self::PROXIED_PERSON_MOVED,
                        'ou=people,dc=foo,dc=bar',
                    ));
                }
            });
            $this->onAnotherConnection($this->removeWatchedSubtree(...));
        }
        self::assertTrue($changed);
    }

    public function testAPersistOfAnAccountRenamedDuringItEndsWithRefreshRequired(): void
    {
        self::assertSame(
            ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED,
            $this->persistAsAccountAcrossAWrite(static fn(LdapClient $writer) => $writer->sendAndReceive(Operations::rename(
                self::PERSIST_ACCOUNT,
                'cn=renamed-user',
            ))),
        );
    }

    public function testAPersistEndsWithRefreshRequiredWhenItsBaseIsReplacedByANewEntryAtItsName(): void
    {
        $this->assertBaseChangeEndsThePersist(
            Operations::read(self::WATCHED),
            static function (LdapClient $writer): void {
                $writer->delete(self::WATCHED);
                $writer->create(Entry::fromArray(
                    self::WATCHED,
                    [
                        'cn' => 'watched',
                        'sn' => 'Replaced',
                        'objectClass' => 'inetOrgPerson',
                    ],
                ));
            },
        );
    }

    public function testAPersistCarriesOnWhenItsBaseIsModified(): void
    {
        self::assertNull($this->persistAcrossABaseWrite(
            Operations::read(self::WATCHED),
            static fn(LdapClient $writer) => $writer->sendAndReceive(Operations::modify(
                self::WATCHED,
                Change::replace(
                    'description',
                    'changed',
                ),
            )),
        ));
    }

    public function testAnIncrementalPollOfADeletedBaseAnswersNoSuchObject(): void
    {
        $this->assertAnIncrementalPollAfterABaseWriteAnswersNoSuchObject(
            static fn(LdapClient $writer) => $writer->delete(self::WATCHED),
        );
    }

    public function testAnIncrementalPollOfARenamedBaseAnswersNoSuchObject(): void
    {
        $this->assertAnIncrementalPollAfterABaseWriteAnswersNoSuchObject(
            static fn(LdapClient $writer) => $writer->rename(
                self::WATCHED,
                'cn=renamed',
            ),
        );
    }

    public function testAnIncrementalPollOfABaseMovedByARenameOfItsParentAnswersNoSuchObject(): void
    {
        $this->assertAnIncrementalPollAfterABaseWriteAnswersNoSuchObject(
            static fn(LdapClient $writer) => $writer->rename(
                self::WATCHED_CONTAINER,
                'ou=moved',
            ),
        );
    }

    /**
     * Server flags shared by every runner.
     *
     * @return list<string>
     */
    protected static function persistServerArgs(): array
    {
        return [
            '--storage=sqlite',
            '--seed=' . self::SEED_LDIF,
            '--allow-sync',
            '--allow-people-sync',
            '--allow-proxy',
            '--manager',
            '--hide-from-sync=' . self::HIDDEN_CONTAINER,
        ];
    }

    protected function boundSync(?FilterInterface $filter = null): SyncRepl
    {
        $client = $this->listenClient();
        $client->bind('cn=user,dc=foo,dc=bar', '12345');

        $syncRepl = $client->syncRepl($filter);
        $syncRepl->request()
            ->base('dc=foo,dc=bar')
            ->useSubtreeScope();

        return $syncRepl;
    }

    /**
     * Fails a listen still running at the deadline, which interrupts its read where no timeout can.
     */
    protected function armListenDeadline(): void
    {
        if (!extension_loaded('pcntl')) {
            return;
        }

        $this->asyncSignals ??= pcntl_async_signals(true);
        pcntl_signal(
            SIGALRM,
            static function (): never {
                throw new RuntimeException(sprintf(
                    'The listen did not end within %d seconds.',
                    self::LISTEN_DEADLINE_SECONDS,
                ));
            },
            false,
        );
        pcntl_alarm(self::LISTEN_DEADLINE_SECONDS);
    }

    private function currentCookie(): string
    {
        $cookie = null;
        $sync = $this->boundSync();
        $sync->useCookieHandler(function (string $value) use (&$cookie): void {
            $cookie = $value;
        });
        $sync->poll();

        self::assertNotNull(
            $cookie,
            'A poll returns the current sync cookie.',
        );

        return $cookie;
    }

    private function onAnotherConnection(Closure $do): void
    {
        $writer = $this->buildClient('tcp');

        try {
            $writer->bind('cn=admin,dc=foo,dc=bar', '12345');
            $do($writer);
        } finally {
            $writer->unbind();
        }
    }

    /**
     * Written before the listen, keeping the adds whose fetch could race the delete out of the persist window.
     *
     * @return array<string, string> each entry's name, by its entryUUID
     */
    private function createASubtree(LdapClient $writer): array
    {
        $writer->create(Entry::fromArray(
            self::IDSET_CONTAINER,
            [
                'ou' => 'idset',
                'objectClass' => 'organizationalUnit',
            ],
        ));
        $names = [
            $this->uuidOf(
                $writer,
                self::IDSET_CONTAINER,
            ) => 'ou=idset',
        ];

        foreach (['idset-one', 'idset-two', 'idset-three'] as $cn) {
            $dn = 'cn=' . $cn . ',' . self::IDSET_CONTAINER;
            $writer->create(Entry::fromArray(
                $dn,
                [
                    'cn' => $cn,
                    'sn' => 'Doomed',
                    'objectClass' => 'inetOrgPerson',
                ],
            ));
            $names[$this->uuidOf(
                $writer,
                $dn,
            )] = 'cn=' . $cn;
        }

        return $names;
    }

    /**
     * Removes the container and its three children with one subtree delete, then writes the marker.
     */
    private function subtreeDeleteThenMarkIt(LdapClient $writer): void
    {
        // Separate deletes can straddle a journal poll, while a subtree delete commits them all together.
        $writer->sendAndReceive(
            Operations::delete(self::IDSET_CONTAINER),
            Controls::subtreeDelete(),
        );
        $writer->create(Entry::fromArray(
            self::IDSET_MARKER,
            [
                'cn' => 'idset-marker',
                'sn' => 'Marker',
                'objectClass' => 'inetOrgPerson',
            ],
        ));
    }

    private function uuidOf(
        LdapClient $client,
        string $dn,
    ): string {
        return (string) $client->read(
            $dn,
            ['entryUUID'],
        )?->get('entryUUID')?->firstValue();
    }

    private function assertBaseChangeEndsThePersist(
        SearchRequest $request,
        Closure $write,
    ): void {
        self::assertSame(
            ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED,
            $this->persistAcrossABaseWrite(
                $request,
                $write,
            ),
        );
    }

    /**
     * The code a persist of the watched subtree ended with once the write was made after its refresh.
     */
    private function persistAcrossABaseWrite(
        SearchRequest $request,
        Closure $write,
    ): ?int {
        $changed = false;

        try {
            $this->onAnotherConnection($this->createWatchedSubtree(...));
            $client = $this->listenClient();
            $client->bind(
                'cn=user,dc=foo,dc=bar',
                '12345',
            );
            $request->useIntermediateResponseHandler($this->changeBaseAfterRefresh(
                $write,
                $changed,
            ));

            $this->armListenDeadline();
            $code = $this->persistUntilItEnds(
                $client,
                $request,
            );
        } finally {
            $this->onAnotherConnection($this->removeWatchedSubtree(...));
        }
        self::assertTrue($changed);

        return $code;
    }

    /**
     * The code a persist ended with once its own account was changed after its refresh, the account restored after.
     */
    private function persistAsAccountAcrossAWrite(Closure $write): ?int
    {
        $changed = false;

        try {
            $this->onAnotherConnection($this->createWatchedSubtree(...));
            $client = $this->listenClient();
            $client->bind(
                self::PERSIST_ACCOUNT,
                '12345',
            );
            $request = Operations::read(self::WATCHED);
            $request->useIntermediateResponseHandler($this->changeBaseAfterRefresh(
                $write,
                $changed,
            ));

            $this->armListenDeadline();
            $code = $this->persistUntilItEnds(
                $client,
                $request,
            );
        } finally {
            $this->onAnotherConnection($this->removeWatchedSubtree(...));
            $this->onAnotherConnection(static function (LdapClient $writer): void {
                if ($writer->read(self::PERSIST_ACCOUNT_RENAMED) !== null) {
                    $writer->sendAndReceive(Operations::rename(
                        self::PERSIST_ACCOUNT_RENAMED,
                        'cn=user',
                    ));
                }
                $locked = $writer->read(
                    self::PERSIST_ACCOUNT,
                    [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME],
                )?->get(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME);
                if ($locked !== null) {
                    $writer->sendAndReceive(Operations::modify(
                        self::PERSIST_ACCOUNT,
                        Change::reset(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
                    ));
                }
            });
        }
        self::assertTrue($changed);

        return $code;
    }

    private function assertAnIncrementalPollAfterABaseWriteAnswersNoSuchObject(Closure $write): void
    {
        try {
            $this->onAnotherConnection($this->createWatchedSubtree(...));
            $syncRepl = $this->boundSync();
            $syncRepl->request()
                ->base(self::WATCHED)
                ->useBaseScope();
            $syncRepl->poll();
            $this->onAnotherConnection($write);

            $this->expectException(OperationException::class);
            $this->expectExceptionCode(ResultCode::NO_SUCH_OBJECT);
            $syncRepl->poll();
        } finally {
            $this->onAnotherConnection($this->removeWatchedSubtree(...));
        }
    }

    /**
     * The code the persist ended with, or null when it carried on past the change and was canceled.
     */
    private function persistUntilItEnds(
        LdapClient $client,
        SearchRequest $request,
        Control ...$controls,
    ): ?int {
        try {
            $client->sendAndReceive(
                $request,
                Controls::syncRequest(mode: SyncRequestControl::MODE_REFRESH_AND_PERSIST),
                ...$controls,
            );
        } catch (OperationException $e) {
            return $e->getCode();
        }

        return null;
    }

    /**
     * Writes once the refresh is done, then cancels on any cookie past it, which only a persist that carried on sends.
     */
    private function changeBaseAfterRefresh(
        Closure $write,
        bool &$changed,
    ): Closure {
        $cookie = null;

        return function (LdapMessageResponse $message) use ($write, &$cookie, &$changed): void {
            $info = $message->getResponse();

            if ($info instanceof SyncRefreshPresent && $info->getRefreshDone()) {
                $cookie = $info->getCookie();
                $this->onAnotherConnection($write);
                $changed = true;
            }

            if ($info instanceof SyncNewCookie && $info->getCookie() !== $cookie) {
                throw new CancelRequestException();
            }
        };
    }

    private function createWatchedSubtree(LdapClient $writer): void
    {
        $writer->create(Entry::fromArray(
            self::WATCHED_CONTAINER,
            [
                'ou' => 'watched',
                'objectClass' => 'organizationalUnit',
            ],
        ));

        foreach ([self::WATCHED => 'watched', self::WATCHED_OTHER => 'other'] as $dn => $cn) {
            $writer->create(Entry::fromArray(
                $dn,
                [
                    'cn' => $cn,
                    'sn' => 'Watched',
                    'objectClass' => 'inetOrgPerson',
                ],
            ));
        }

        $writer->create(Entry::fromArray(
            self::WATCHED_ALIAS,
            [
                'cn' => 'watched-alias',
                'objectClass' => ['top', 'alias', 'extensibleObject'],
                'aliasedObjectName' => self::WATCHED,
            ],
        ));
    }

    private function removeWatchedSubtree(LdapClient $writer): void
    {
        foreach ([self::WATCHED_CONTAINER, self::MOVED_CONTAINER] as $dn) {
            if ($writer->read($dn) === null) {
                continue;
            }

            $writer->sendAndReceive(
                Operations::delete($dn),
                Controls::subtreeDelete(),
            );
        }
    }

    private function refreshResultOf(
        string $dn,
        string $password,
        FilterInterface $filter,
        bool $isListening = false,
    ): int {
        $client = $this->listenClient();
        $client->bind(
            $dn,
            $password,
        );
        $syncRepl = $client->syncRepl($filter);
        $syncRepl->request()
            ->base('dc=foo,dc=bar')
            ->useSubtreeScope();

        try {
            $isListening
                ? $syncRepl->listen()
                : $syncRepl->poll();

            return ResultCode::SUCCESS;
        } catch (OperationException $e) {
            return $e->getCode();
        } finally {
            $client->unbind();
        }
    }

    private function listenClient(): LdapClient
    {
        return $this->getClient(
            (new ClientOptions())
                ->setPort(TestWorker::port())
                ->setTransport('tcp')
                ->setServers(['127.0.0.1'])
                ->setSslValidateCert(false)
                ->setTimeoutRead(self::LISTEN_READ_TIMEOUT),
        );
    }
}
