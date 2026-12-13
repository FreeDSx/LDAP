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
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\Sync\SyncDoneControl;
use FreeDSx\Ldap\Control\Sync\SyncStateControl;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\AbandonRequest;
use FreeDSx\Ldap\Operation\Request\CancelRequest;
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
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\JournalLapsedException;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\LinkedLeafWitness;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeStream;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ReplicaId;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Operation\OperationOutcomeResult;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Server\Token\TokenRevocationInterface;
use FreeDSx\Ldap\Sync\Provider\Result\SyncResult;
use FreeDSx\Ldap\Sync\Provider\Result\SyncResultProjector;
use FreeDSx\Ldap\Sync\Provider\Source\SyncPersistStreamer;
use Generator;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\CallbackSleeper;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\UidLinkSchema;

final class SyncPersistStreamerTest extends TestCase
{
    use ServerContainerTrait;

    private const ORIGIN = 'test-origin';

    private const ENTRY_DN = 'cn=new,dc=example,dc=com';

    private const ENTRY_UUID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

    private const HIDDEN = 'ou=hidden,dc=example,dc=com';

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

    private Closure $onSleep;

    private Closure $onFind;

    private ?EntryProjection $readWith = null;

    private int $visibilityChecks = 0;

    private bool $filterMatches = true;

    private bool $revoked = false;

    /**
     * @var list<string>
     */
    private array $reads = [];

    protected function setUp(): void
    {
        $this->onSleep = static function (): void {};
        $this->onFind = static function (): void {};
        $this->journal = new InMemoryChangeJournal(new ReplicaId(self::ORIGIN));
        $this->token = $this->createMock(TokenInterface::class);

        $this->queue = $this->createMock(ServerQueue::class);
        $this->queue
            ->method('sendMessages')
            ->willReturnCallback(function (iterable $responses): ServerQueue {
                foreach ($responses as $response) {
                    if (!$response instanceof LdapMessageResponse) {
                        continue;
                    }

                    $this->sent[] = $response;
                }

                return $this->queue;
            });
        $this->queue
            ->method('pollMessage')
            ->willReturnCallback(fn(): ?LdapMessageRequest => array_shift($this->cancelSignals));

        $this->entries = $this->createMock(ReadEntryInterface::class);
        $this->entries
            ->method('findByUuid')
            ->willReturnCallback(function (string $uuid, EntryProjection $projection): ?Entry {
                $this->readWith = $projection;
                $this->reads[] = $uuid;
                ($this->onFind)();

                return $this->liveEntryHolding($uuid);
            });

        $accessControl = $this->createMock(AccessControlInterface::class);
        $accessControl
            ->method('isEntryVisible')
            ->willReturnCallback(function (TokenInterface $token, Entry $entry): bool {
                $this->visibilityChecks++;

                return !$entry
                    ->getDn()
                    ->isDescendantOf(new Dn(self::HIDDEN));
            });
        $filterEvaluator = $this->createMock(FilterEvaluatorInterface::class);
        $filterEvaluator
            ->method('evaluate')
            ->willReturnCallback(fn(): bool => $this->filterMatches);

        $revocation = $this->createStub(TokenRevocationInterface::class);
        $revocation
            ->method('isRevoked')
            ->willReturnCallback(fn(): bool => $this->revoked);

        $linked = new LinkedAttributes(UidLinkSchema::load());
        $this->subject = new SyncPersistStreamer(
            entries: $this->entries,
            projector: new SyncResultProjector(
                accessControl: $accessControl,
                filterEvaluator: $filterEvaluator,
                schema: SchemaResource::Core->load(),
                linkedLeaves: $this->fromContainer(LinkedLeafWitness::class),
                linked: $linked,
            ),
            stream: new ChangeStream(
                $this->journal,
                pageSize: 1,
            ),
            linked: $linked,
            sleeper: new CallbackSleeper(fn() => ($this->onSleep)()),
            namingContexts: NamingContextRegistry::forServer(),
            pollInterval: 0.0,
            revocation: $revocation,
        );
    }

    public function test_project_since_sends_each_entry_once_in_the_order_of_its_latest_change(): void
    {
        $this->liveEntries['cn=a,dc=example,dc=com'] = $this->entryAt(
            'cn=a,dc=example,dc=com',
            'aaaaaaaa-aaaa-4aaa-8aaa-000000000001',
        );
        $this->liveEntries['cn=b,dc=example,dc=com'] = $this->entryAt(
            'cn=b,dc=example,dc=com',
            'aaaaaaaa-aaaa-4aaa-8aaa-000000000002',
        );
        $this->appendFor(
            ChangeType::Add,
            'cn=a,dc=example,dc=com',
            'aaaaaaaa-aaaa-4aaa-8aaa-000000000001',
        );
        $this->appendFor(
            ChangeType::Add,
            'cn=b,dc=example,dc=com',
            'aaaaaaaa-aaaa-4aaa-8aaa-000000000002',
        );
        $this->appendFor(
            ChangeType::Modify,
            'cn=b,dc=example,dc=com',
            'aaaaaaaa-aaaa-4aaa-8aaa-000000000002',
        );
        $this->appendFor(
            ChangeType::Modify,
            'cn=a,dc=example,dc=com',
            'aaaaaaaa-aaaa-4aaa-8aaa-000000000001',
        );

        $results = iterator_to_array($this->subject->projectSince(
            0,
            4,
            $this->request(),
            $this->token,
            refresh: false,
        ));

        self::assertSame(
            [
                'cn=b,dc=example,dc=com',
                'cn=a,dc=example,dc=com',
            ],
            array_map(
                static fn(SyncResult $result): string => $result->entry->getEntry()->getDn()->toString(),
                $results,
            ),
        );
    }

    public function test_a_sync_from_the_root_leaves_out_the_changes_to_the_server_configuration(): void
    {
        $this->journalSectionAndUserChanges();

        self::assertSame(
            ['cn=a,dc=example,dc=com'],
            $this->projectedDnsAt(''),
        );
    }

    public function test_a_sync_of_the_shared_configuration_sees_its_changes(): void
    {
        $this->journalSectionAndUserChanges();

        self::assertSame(
            [ConfigDn::Limits->value],
            $this->projectedDnsAt(ConfigDn::Shared->value),
        );
    }

    public function test_an_entry_moved_into_a_hidden_place_is_deleted_at_its_last_visible_dn(): void
    {
        $this->liveEntries['cn=a,ou=hidden,dc=example,dc=com'] = $this->entryAt(
            'cn=a,ou=hidden,dc=example,dc=com',
            self::ENTRY_UUID,
        );
        $this->appendMove(
            'cn=a,dc=example,dc=com',
            'cn=a,ou=hidden,dc=example,dc=com',
        );

        self::assertSame(
            [[SyncStateControl::STATE_DELETE, 'cn=a,dc=example,dc=com']],
            $this->projected(),
        );
    }

    public function test_an_entry_moved_out_of_the_content_is_deleted_at_its_previous_dn(): void
    {
        $this->liveEntries['cn=a,dc=other,dc=com'] = $this->entryAt(
            'cn=a,dc=other,dc=com',
            self::ENTRY_UUID,
        );
        $this->appendMove(
            'cn=a,dc=example,dc=com',
            'cn=a,dc=other,dc=com',
        );

        self::assertSame(
            [[SyncStateControl::STATE_DELETE, 'cn=a,dc=example,dc=com']],
            $this->projected(),
        );
    }

    public function test_an_entry_added_and_hidden_in_one_window_is_deleted_where_it_was_added(): void
    {
        $this->liveEntries['cn=a,ou=hidden,dc=example,dc=com'] = $this->entryAt(
            'cn=a,ou=hidden,dc=example,dc=com',
            self::ENTRY_UUID,
        );
        $this->appendFor(
            ChangeType::Add,
            'cn=a,dc=example,dc=com',
            self::ENTRY_UUID,
        );
        $this->appendMove(
            'cn=a,dc=example,dc=com',
            'cn=a,ou=hidden,dc=example,dc=com',
        );

        self::assertSame(
            [[SyncStateControl::STATE_DELETE, 'cn=a,dc=example,dc=com']],
            $this->projected(),
        );
    }

    public function test_an_entry_added_where_the_consumer_cannot_see_it_is_never_named(): void
    {
        $this->liveEntries['cn=a,dc=other,dc=com'] = $this->entryAt(
            'cn=a,dc=other,dc=com',
            self::ENTRY_UUID,
        );
        $this->appendFor(
            ChangeType::Add,
            'cn=a,ou=hidden,dc=example,dc=com',
            self::ENTRY_UUID,
        );
        $this->appendMove(
            'cn=a,ou=hidden,dc=example,dc=com',
            'cn=a,dc=other,dc=com',
        );

        self::assertSame(
            [],
            $this->projected(),
        );
    }

    public function test_a_delete_after_several_moves_is_named_by_its_dn_at_deletion(): void
    {
        $this->appendMove(
            'cn=a,dc=example,dc=com',
            'cn=b,dc=example,dc=com',
        );
        $this->appendMove(
            'cn=b,dc=example,dc=com',
            'cn=c,dc=example,dc=com',
        );
        $this->appendDelete('cn=c,dc=example,dc=com');

        self::assertSame(
            [[SyncStateControl::STATE_DELETE, 'cn=c,dc=example,dc=com']],
            $this->projected(),
        );
    }

    public function test_a_delete_after_a_move_into_a_hidden_place_is_named_where_it_was_last_visible(): void
    {
        $this->appendMove(
            'cn=a,dc=example,dc=com',
            'cn=a,ou=hidden,dc=example,dc=com',
        );
        $this->appendDelete('cn=a,ou=hidden,dc=example,dc=com');

        self::assertSame(
            [[SyncStateControl::STATE_DELETE, 'cn=a,dc=example,dc=com']],
            $this->projected(),
        );
    }

    public function test_a_delete_where_the_identity_never_saw_the_entry_is_withheld(): void
    {
        $this->appendDelete('cn=a,ou=hidden,dc=example,dc=com');

        self::assertSame(
            [],
            $this->projected(),
        );
    }

    public function test_an_entry_moved_in_from_outside_then_hidden_is_deleted_where_it_was_visible(): void
    {
        $this->liveEntries['cn=a,ou=hidden,dc=example,dc=com'] = $this->entryAt(
            'cn=a,ou=hidden,dc=example,dc=com',
            self::ENTRY_UUID,
        );
        $this->appendMove(
            'cn=a,dc=other,dc=com',
            'cn=a,dc=example,dc=com',
        );
        $this->appendMove(
            'cn=a,dc=example,dc=com',
            'cn=a,ou=hidden,dc=example,dc=com',
        );

        self::assertSame(
            [[SyncStateControl::STATE_DELETE, 'cn=a,dc=example,dc=com']],
            $this->projected(),
        );
    }

    public function test_an_entry_hidden_and_visible_again_in_one_window_is_sent_as_a_modify(): void
    {
        $this->liveEntries['cn=b,dc=example,dc=com'] = $this->entryAt(
            'cn=b,dc=example,dc=com',
            self::ENTRY_UUID,
        );
        $this->appendMove(
            'cn=a,dc=example,dc=com',
            'cn=a,ou=hidden,dc=example,dc=com',
        );
        $this->appendMove(
            'cn=a,ou=hidden,dc=example,dc=com',
            'cn=b,dc=example,dc=com',
        );

        self::assertSame(
            [[SyncStateControl::STATE_MODIFY, 'cn=b,dc=example,dc=com']],
            $this->projected(),
        );
    }

    public function test_a_run_of_modifies_checks_visibility_once_in_the_window_and_once_when_sent(): void
    {
        $this->liveEntries[self::ENTRY_DN] = $this->entry();
        $this->append(ChangeType::Modify);
        $this->append(ChangeType::Modify);
        $this->append(ChangeType::Modify);

        $this->projected();

        self::assertSame(
            2,
            $this->visibilityChecks,
        );
    }

    public function test_a_modify_out_of_the_filter_then_a_delete_sends_the_delete(): void
    {
        $this->filterMatches = false;
        $this->append(ChangeType::Modify);
        $this->appendDelete(self::ENTRY_DN);

        self::assertSame(
            [[SyncStateControl::STATE_DELETE, self::ENTRY_DN]],
            $this->projected(),
        );
    }

    public function test_a_lone_delete_out_of_the_filter_is_withheld(): void
    {
        $this->filterMatches = false;
        $this->appendDelete(self::ENTRY_DN);

        self::assertSame(
            [],
            $this->projected(),
        );
    }

    public function test_a_changed_entry_gone_when_fetched_is_deleted_at_its_last_visible_dn(): void
    {
        $this->append(ChangeType::Modify);

        self::assertSame(
            [[SyncStateControl::STATE_DELETE, self::ENTRY_DN]],
            $this->projected(),
        );
    }

    public function test_an_entry_moved_out_of_the_content_and_deleted_there_is_deleted_at_its_last_visible_dn(): void
    {
        $this->appendMove(
            'cn=a,dc=example,dc=com',
            'cn=a,dc=other,dc=com',
        );
        $this->appendDelete('cn=a,dc=other,dc=com');

        self::assertSame(
            [[SyncStateControl::STATE_DELETE, 'cn=a,dc=example,dc=com']],
            $this->projected(),
        );
    }

    public function test_a_changed_entry_gone_when_fetched_that_was_never_visible_sends_nothing(): void
    {
        $this->appendFor(
            ChangeType::Modify,
            'cn=a,ou=hidden,dc=example,dc=com',
            self::ENTRY_UUID,
        );

        self::assertSame(
            [],
            $this->projected(),
        );
    }

    public function test_each_entry_is_sent_after_the_window_entry_now_holding_its_parent_dn(): void
    {
        $sales = 'aaaaaaaa-aaaa-4aaa-8aaa-000000000001';
        $old1 = 'aaaaaaaa-aaaa-4aaa-8aaa-000000000002';
        $carl = 'aaaaaaaa-aaaa-4aaa-8aaa-000000000003';
        $newSales = 'aaaaaaaa-aaaa-4aaa-8aaa-000000000004';
        $this->live(
            'ou=sales-old,dc=example,dc=com',
            $sales,
        );
        $this->live(
            'cn=old1,ou=sales-old,dc=example,dc=com',
            $old1,
        );
        $this->live(
            'ou=sales,dc=example,dc=com',
            $newSales,
        );
        $this->live(
            'cn=carl,ou=sales,dc=example,dc=com',
            $carl,
        );
        $this->appendMove(
            'ou=sales,dc=example,dc=com',
            'ou=sales-old,dc=example,dc=com',
            $sales,
        );
        $this->appendMove(
            'cn=old1,ou=sales,dc=example,dc=com',
            'cn=old1,ou=sales-old,dc=example,dc=com',
            $old1,
        );
        $this->appendMove(
            'cn=carl,dc=example,dc=com',
            'cn=carl,ou=newsales,dc=example,dc=com',
            $carl,
        );
        $this->appendMove(
            'ou=newsales,dc=example,dc=com',
            'ou=sales,dc=example,dc=com',
            $newSales,
        );
        $this->appendMove(
            'cn=carl,ou=newsales,dc=example,dc=com',
            'cn=carl,ou=sales,dc=example,dc=com',
            $carl,
        );
        $this->appendFor(
            ChangeType::Modify,
            'ou=sales-old,dc=example,dc=com',
            $sales,
        );

        self::assertSame(
            [
                [SyncStateControl::STATE_MODIFY, 'ou=sales-old,dc=example,dc=com'],
                [SyncStateControl::STATE_MODIFY, 'cn=old1,ou=sales-old,dc=example,dc=com'],
                [SyncStateControl::STATE_MODIFY, 'ou=sales,dc=example,dc=com'],
                [SyncStateControl::STATE_MODIFY, 'cn=carl,ou=sales,dc=example,dc=com'],
            ],
            $this->projected(),
        );
    }

    public function test_a_new_parent_is_sent_before_the_child_moved_under_it(): void
    {
        $this->appendNewParentAndChild();

        self::assertSame(
            [
                [SyncStateControl::STATE_ADD, 'ou=p,dc=example,dc=com'],
                [SyncStateControl::STATE_MODIFY, 'cn=a,ou=p,dc=example,dc=com'],
            ],
            $this->projected(),
        );
    }

    public function test_an_entry_sent_ahead_of_its_own_change_is_read_once(): void
    {
        $parent = $this->appendNewParentAndChild();

        $this->projected();

        self::assertSame(
            [self::ENTRY_UUID, $parent],
            $this->reads,
        );
    }

    public function test_a_delete_a_rename_onto_its_dn_and_an_add_at_the_freed_dn_keep_their_order(): void
    {
        $robert = 'aaaaaaaa-aaaa-4aaa-8aaa-000000000001';
        $newRobert = 'aaaaaaaa-aaaa-4aaa-8aaa-000000000002';
        $this->live(
            'cn=bob,dc=example,dc=com',
            $robert,
        );
        $this->live(
            'cn=robert,dc=example,dc=com',
            $newRobert,
        );
        $this->appendDelete('cn=bob,dc=example,dc=com');
        $this->appendMove(
            'cn=robert,dc=example,dc=com',
            'cn=bob,dc=example,dc=com',
            $robert,
        );
        $this->appendFor(
            ChangeType::Add,
            'cn=robert,dc=example,dc=com',
            $newRobert,
        );

        self::assertSame(
            [
                [SyncStateControl::STATE_DELETE, 'cn=bob,dc=example,dc=com'],
                [SyncStateControl::STATE_MODIFY, 'cn=bob,dc=example,dc=com'],
                [SyncStateControl::STATE_ADD, 'cn=robert,dc=example,dc=com'],
            ],
            $this->projected(),
        );
    }

    public function test_entries_whose_drifted_parents_name_each_other_are_each_sent_once(): void
    {
        $other = 'aaaaaaaa-aaaa-4aaa-8aaa-000000000001';
        $this->live(
            'ou=a,ou=b,dc=example,dc=com',
            self::ENTRY_UUID,
        );
        $this->live(
            'ou=b,ou=a,dc=example,dc=com',
            $other,
        );
        $this->appendMove(
            'ou=a1,dc=example,dc=com',
            'ou=a,dc=example,dc=com',
        );
        $this->appendMove(
            'ou=b1,dc=example,dc=com',
            'ou=b,dc=example,dc=com',
            $other,
        );

        self::assertSame(
            [
                [SyncStateControl::STATE_MODIFY, 'ou=b,ou=a,dc=example,dc=com'],
                [SyncStateControl::STATE_MODIFY, 'ou=a,ou=b,dc=example,dc=com'],
            ],
            $this->projected(),
        );
    }

    public function test_a_group_is_sent_after_the_new_entry_its_member_names(): void
    {
        $bob = 'aaaaaaaa-aaaa-4aaa-8aaa-000000000001';
        $group = 'aaaaaaaa-aaaa-4aaa-8aaa-000000000002';
        $this->live(
            'cn=bob,dc=example,dc=com',
            $bob,
        );
        $this->liveGroup(
            $group,
            'cn=bob,dc=example,dc=com',
        );
        $this->appendDelete('cn=bob,dc=example,dc=com');
        $this->appendFor(
            ChangeType::Add,
            'cn=bob,dc=example,dc=com',
            $bob,
        );
        $this->appendFor(
            ChangeType::Modify,
            'cn=staff,dc=example,dc=com',
            $group,
        );
        $this->appendFor(
            ChangeType::Modify,
            'cn=bob,dc=example,dc=com',
            $bob,
        );

        self::assertSame(
            [
                [SyncStateControl::STATE_DELETE, 'cn=bob,dc=example,dc=com'],
                [SyncStateControl::STATE_ADD, 'cn=bob,dc=example,dc=com'],
                [SyncStateControl::STATE_MODIFY, 'cn=staff,dc=example,dc=com'],
            ],
            $this->projected(),
        );
    }

    public function test_a_group_is_sent_after_the_new_entry_its_member_names_with_a_uid(): void
    {
        $bob = 'aaaaaaaa-aaaa-4aaa-8aaa-000000000001';
        $group = 'aaaaaaaa-aaaa-4aaa-8aaa-000000000002';
        $this->live(
            'cn=bob,dc=example,dc=com',
            $bob,
        );
        $this->liveEntries['cn=staff,dc=example,dc=com'] = Entry::create(
            'cn=staff,dc=example,dc=com',
            [
                'cn' => 'staff',
                UidLinkSchema::ATTRIBUTE => "cn=bob,dc=example,dc=com#'01'B",
                'entryUUID' => $group,
            ],
        );
        $this->appendDelete('cn=bob,dc=example,dc=com');
        $this->appendFor(
            ChangeType::Add,
            'cn=bob,dc=example,dc=com',
            $bob,
        );
        $this->appendFor(
            ChangeType::Modify,
            'cn=staff,dc=example,dc=com',
            $group,
        );
        $this->appendFor(
            ChangeType::Modify,
            'cn=bob,dc=example,dc=com',
            $bob,
        );

        self::assertSame(
            [
                [SyncStateControl::STATE_DELETE, 'cn=bob,dc=example,dc=com'],
                [SyncStateControl::STATE_ADD, 'cn=bob,dc=example,dc=com'],
                [SyncStateControl::STATE_MODIFY, 'cn=staff,dc=example,dc=com'],
            ],
            $this->projected(),
        );
    }

    public function test_a_group_naming_a_new_entry_and_its_new_parent_is_sent_after_both_in_tree_order(): void
    {
        $parent = 'aaaaaaaa-aaaa-4aaa-8aaa-000000000001';
        $group = 'aaaaaaaa-aaaa-4aaa-8aaa-000000000002';
        $this->live(
            'ou=p,dc=example,dc=com',
            $parent,
        );
        $this->live(
            'cn=a,ou=p,dc=example,dc=com',
            self::ENTRY_UUID,
        );
        $this->liveGroup(
            $group,
            'cn=a,ou=p,dc=example,dc=com',
            'ou=p,dc=example,dc=com',
        );
        $this->appendFor(
            ChangeType::Add,
            'ou=p,dc=example,dc=com',
            $parent,
        );
        $this->appendFor(
            ChangeType::Add,
            'cn=a,ou=p,dc=example,dc=com',
            self::ENTRY_UUID,
        );
        $this->appendFor(
            ChangeType::Modify,
            'cn=staff,dc=example,dc=com',
            $group,
        );
        $this->appendFor(
            ChangeType::Modify,
            'ou=p,dc=example,dc=com',
            $parent,
        );
        $this->append(ChangeType::Modify);

        self::assertSame(
            [
                [SyncStateControl::STATE_ADD, 'ou=p,dc=example,dc=com'],
                [SyncStateControl::STATE_ADD, 'cn=a,ou=p,dc=example,dc=com'],
                [SyncStateControl::STATE_MODIFY, 'cn=staff,dc=example,dc=com'],
            ],
            $this->projected(),
        );
    }

    public function test_a_new_parent_whose_link_names_its_new_child_is_sent_before_it(): void
    {
        $parent = 'aaaaaaaa-aaaa-4aaa-8aaa-000000000001';
        $this->live(
            'ou=p,dc=example,dc=com',
            $parent,
            'cn=a,ou=p,dc=example,dc=com',
        );
        $this->live(
            'cn=a,ou=p,dc=example,dc=com',
            self::ENTRY_UUID,
        );
        $this->appendFor(
            ChangeType::Add,
            'ou=p,dc=example,dc=com',
            $parent,
        );
        $this->appendFor(
            ChangeType::Add,
            'cn=a,ou=p,dc=example,dc=com',
            self::ENTRY_UUID,
        );
        $this->appendFor(
            ChangeType::Modify,
            'ou=p,dc=example,dc=com',
            $parent,
        );
        $this->appendFor(
            ChangeType::Modify,
            'cn=a,ou=p,dc=example,dc=com',
            self::ENTRY_UUID,
        );

        self::assertSame(
            [
                [SyncStateControl::STATE_ADD, 'ou=p,dc=example,dc=com'],
                [SyncStateControl::STATE_ADD, 'cn=a,ou=p,dc=example,dc=com'],
            ],
            $this->projected(),
        );
    }

    public function test_a_link_leading_back_beneath_a_new_parent_is_sent_before_the_entry_it_names(): void
    {
        $parent = 'aaaaaaaa-aaaa-4aaa-8aaa-000000000001';
        $linking = 'aaaaaaaa-aaaa-4aaa-8aaa-000000000002';
        $this->live(
            'ou=p,dc=example,dc=com',
            $parent,
            'cn=q,dc=example,dc=com',
        );
        $this->live(
            'cn=q,dc=example,dc=com',
            $linking,
            'cn=a,ou=p,dc=example,dc=com',
        );
        $this->live(
            'cn=a,ou=p,dc=example,dc=com',
            self::ENTRY_UUID,
        );
        $this->appendFor(
            ChangeType::Add,
            'ou=p,dc=example,dc=com',
            $parent,
        );
        $this->appendFor(
            ChangeType::Add,
            'cn=a,ou=p,dc=example,dc=com',
            self::ENTRY_UUID,
        );
        $this->appendFor(
            ChangeType::Add,
            'cn=q,dc=example,dc=com',
            $linking,
        );
        $this->appendFor(
            ChangeType::Modify,
            'ou=p,dc=example,dc=com',
            $parent,
        );
        $this->appendFor(
            ChangeType::Modify,
            'cn=q,dc=example,dc=com',
            $linking,
        );
        $this->appendFor(
            ChangeType::Modify,
            'cn=a,ou=p,dc=example,dc=com',
            self::ENTRY_UUID,
        );

        self::assertSame(
            [
                [SyncStateControl::STATE_ADD, 'cn=q,dc=example,dc=com'],
                [SyncStateControl::STATE_ADD, 'ou=p,dc=example,dc=com'],
                [SyncStateControl::STATE_ADD, 'cn=a,ou=p,dc=example,dc=com'],
            ],
            $this->projected(),
        );
    }

    public function test_a_changed_group_naming_its_own_new_child_is_sent_after_it(): void
    {
        $group = 'aaaaaaaa-aaaa-4aaa-8aaa-000000000001';
        $this->liveGroup(
            $group,
            'cn=a,cn=staff,dc=example,dc=com',
        );
        $this->live(
            'cn=a,cn=staff,dc=example,dc=com',
            self::ENTRY_UUID,
        );
        $this->appendFor(
            ChangeType::Add,
            'cn=a,cn=staff,dc=example,dc=com',
            self::ENTRY_UUID,
        );
        $this->appendFor(
            ChangeType::Modify,
            'cn=staff,dc=example,dc=com',
            $group,
        );
        $this->appendFor(
            ChangeType::Modify,
            'cn=a,cn=staff,dc=example,dc=com',
            self::ENTRY_UUID,
        );

        self::assertSame(
            [
                [SyncStateControl::STATE_ADD, 'cn=a,cn=staff,dc=example,dc=com'],
                [SyncStateControl::STATE_MODIFY, 'cn=staff,dc=example,dc=com'],
            ],
            $this->projected(),
        );
    }

    public function test_a_link_naming_a_new_entry_in_another_case_still_sends_the_entry_first(): void
    {
        $group = 'aaaaaaaa-aaaa-4aaa-8aaa-000000000001';
        $this->live(
            'cn=bob,dc=example,dc=com',
            self::ENTRY_UUID,
        );
        $this->liveGroup(
            $group,
            'CN=Bob,DC=Example,DC=Com',
        );
        $this->appendFor(
            ChangeType::Add,
            'cn=bob,dc=example,dc=com',
            self::ENTRY_UUID,
        );
        $this->appendFor(
            ChangeType::Modify,
            'cn=staff,dc=example,dc=com',
            $group,
        );
        $this->appendFor(
            ChangeType::Modify,
            'cn=bob,dc=example,dc=com',
            self::ENTRY_UUID,
        );

        self::assertSame(
            [
                [SyncStateControl::STATE_ADD, 'cn=bob,dc=example,dc=com'],
                [SyncStateControl::STATE_MODIFY, 'cn=staff,dc=example,dc=com'],
            ],
            $this->projected(),
        );
    }

    public function test_a_new_entry_a_group_names_where_the_identity_cannot_see_it_is_never_sent(): void
    {
        $group = 'aaaaaaaa-aaaa-4aaa-8aaa-000000000001';
        $this->live(
            'cn=a,' . self::HIDDEN,
            self::ENTRY_UUID,
        );
        $this->liveGroup(
            $group,
            'cn=a,' . self::HIDDEN,
        );
        $this->appendFor(
            ChangeType::Add,
            'cn=a,' . self::HIDDEN,
            self::ENTRY_UUID,
        );
        $this->appendFor(
            ChangeType::Modify,
            'cn=staff,dc=example,dc=com',
            $group,
        );
        $this->appendFor(
            ChangeType::Modify,
            'cn=a,' . self::HIDDEN,
            self::ENTRY_UUID,
        );

        self::assertSame(
            [
                [SyncStateControl::STATE_MODIFY, 'cn=staff,dc=example,dc=com'],
            ],
            $this->projected(),
        );
    }

    public function test_a_journal_trimmed_mid_projection_ends_the_stream_with_refresh_required(): void
    {
        foreach (['1', '2', '3'] as $n) {
            $dn = "cn=e{$n},dc=example,dc=com";
            $uuid = "aaaaaaaa-aaaa-4aaa-8aaa-00000000000{$n}";
            $this->liveEntries[$dn] = $this->entryAt(
                $dn,
                $uuid,
            );
            $this->appendFor(
                ChangeType::Add,
                $dn,
                $uuid,
            );
        }
        $this->onFind = fn() => $this->journal->prune(new RetentionPolicy(maxRecords: 1));

        $this->drive($this->subject);

        $done = $this->firstSent(fn(LdapMessageResponse $m): bool => $m->getResponse() instanceof SearchResultDone);
        self::assertNotNull($done);
        $response = $done->getResponse();
        self::assertInstanceOf(SearchResultDone::class, $response);
        self::assertSame(
            ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED,
            $response->getResultCode(),
        );
        $syncDone = $done->controls()->getByClass(SyncDoneControl::class);
        self::assertNotNull($syncDone);
        self::assertNull($syncDone->getCookie());
    }

    public function test_responses_are_passed_through_and_a_lapse_ends_them_with_refresh_required(): void
    {
        $responses = (static function (): Generator {
            yield new LdapMessageResponse(
                5,
                new SyncNewCookie('cookie'),
            );

            throw new JournalLapsedException(0);
        })();

        $sent = iterator_to_array(
            $this->subject->endOnLapse(
                $responses,
                5,
            ),
            false,
        );

        self::assertCount(
            2,
            $sent,
        );
        self::assertInstanceOf(
            SyncNewCookie::class,
            $sent[0]->getResponse(),
        );
        $done = $sent[1]->getResponse();
        self::assertInstanceOf(
            SearchResultDone::class,
            $done,
        );
        self::assertSame(
            ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED,
            $done->getResultCode(),
        );
    }

    public function test_a_cancel_closes_the_stream_with_a_canceled_result_and_acknowledges_the_cancel(): void
    {
        $this->cancelSignals = [new LdapMessageRequest(9, new CancelRequest(5))];

        $this->drive($this->subject);

        $done = $this->firstSent(fn(LdapMessageResponse $m): bool => $m->getResponse() instanceof SearchResultDone);
        self::assertNotNull($done);
        $response = $done->getResponse();
        self::assertInstanceOf(SearchResultDone::class, $response);
        self::assertSame(
            ResultCode::CANCELED,
            $response->getResultCode(),
        );
        self::assertSame(
            5,
            $done->getMessageId(),
        );
        self::assertNotNull($done->controls()->getByClass(SyncDoneControl::class));

        $ack = $this->firstSent(fn(LdapMessageResponse $m): bool => $m->getMessageId() === 9);
        self::assertNotNull($ack);
    }

    public function test_an_abandon_closes_the_stream_without_any_response(): void
    {
        $this->cancelSignals = [new LdapMessageRequest(9, new AbandonRequest(5))];

        $this->drive($this->subject);

        self::assertNull(
            $this->firstSent(fn(LdapMessageResponse $m): bool => $m->getResponse() instanceof SearchResultDone),
            'An abandon must not produce a SearchResultDone.',
        );
        self::assertNotNull(
            $this->firstSent(fn(LdapMessageResponse $m): bool => $m->getResponse() instanceof SyncNewCookie),
        );
    }

    public function test_a_revoked_identity_ends_the_stream_at_the_next_poll(): void
    {
        $this->onSleep = function (): void {
            $this->revoked = true;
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
        self::assertNotNull(
            $this->firstSent(fn(LdapMessageResponse $m): bool => $m->getResponse() instanceof SyncNewCookie),
        );
    }

    public function test_a_change_that_lands_during_the_loop_is_pushed_as_an_add(): void
    {
        $this->liveEntries[self::ENTRY_DN] = $this->entry();
        $this->onSleep = function (): void {
            $this->append(ChangeType::Add);
            $this->cancelSignals[] = new LdapMessageRequest(9, new CancelRequest(5));
        };

        $this->drive($this->subject);

        $entry = $this->firstSent(fn(LdapMessageResponse $m): bool => $m->getResponse() instanceof SearchResultEntry);
        self::assertNotNull($entry);
        $response = $entry->getResponse();
        self::assertInstanceOf(SearchResultEntry::class, $response);
        self::assertSame(
            self::ENTRY_DN,
            $response->getEntry()->getDn()->toString(),
        );
        $state = $entry->controls()->getByClass(SyncStateControl::class);
        self::assertNotNull($state);
        self::assertSame(
            SyncStateControl::STATE_ADD,
            $state->getState(),
        );
    }

    public function test_a_trim_past_the_consumer_position_ends_with_refresh_required(): void
    {
        $journal = $this->createMock(ChangeJournalInterface::class);
        $journal
            ->method('latestSeq')
            ->willReturn(5);
        $journal
            ->method('retainsSince')
            ->willReturn(false);
        $journal
            ->method('origin')
            ->willReturn(new ReplicaId(self::ORIGIN));

        $subject = new SyncPersistStreamer(
            entries: $this->entries,
            projector: new SyncResultProjector(
                accessControl: $this->createMock(AccessControlInterface::class),
                filterEvaluator: $this->createMock(FilterEvaluatorInterface::class),
                schema: SchemaResource::Core->load(),
                linkedLeaves: $this->fromContainer(LinkedLeafWitness::class),
            ),
            stream: new ChangeStream($journal),
            linked: $this->fromContainer(LinkedAttributes::class),
            sleeper: new CallbackSleeper(),
            namingContexts: NamingContextRegistry::forServer(),
            pollInterval: 0.0,
        );

        $this->drive($subject);

        $done = $this->firstSent(fn(LdapMessageResponse $m): bool => $m->getResponse() instanceof SearchResultDone);
        self::assertNotNull($done);
        $response = $done->getResponse();
        self::assertInstanceOf(SearchResultDone::class, $response);
        self::assertSame(
            ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED,
            $response->getResultCode(),
        );
    }

    public function test_project_since_reads_no_change_past_the_through_seq(): void
    {
        $this->liveEntries[self::ENTRY_DN] = $this->entry();
        $this->append(ChangeType::Add);
        $this->append(ChangeType::Modify);

        $results = iterator_to_array($this->subject->projectSince(
            0,
            1,
            $this->request(),
            $this->token,
            refresh: false,
        ));

        self::assertCount(
            1,
            $results,
        );
        self::assertSame(
            SyncStateControl::STATE_ADD,
            $results[0]->control->getState(),
        );
    }

    public function test_a_refresh_since_a_cookie_sends_its_changes_as_responses_to_the_search(): void
    {
        $this->liveEntries[self::ENTRY_DN] = $this->entry();
        $this->append(ChangeType::Modify);

        $responses = iterator_to_array($this->subject->refreshSince(
            0,
            1,
            $this->request(),
            $this->token,
            7,
        ));
        $control = $responses[0]->controls()->get(Control::OID_SYNC_STATE);

        self::assertSame(
            [
                1,
                7,
                SyncStateControl::STATE_ADD,
            ],
            [
                count($responses),
                $responses[0]->getMessageId(),
                $control instanceof SyncStateControl ? $control->getState() : null,
            ],
        );
    }

    public function test_a_refresh_sends_a_changed_entry_as_an_add(): void
    {
        $this->liveEntries[self::ENTRY_DN] = $this->entry();
        $this->append(ChangeType::Modify);

        $results = iterator_to_array($this->subject->projectSince(
            0,
            1,
            $this->request(),
            $this->token,
            refresh: true,
        ));

        self::assertSame(
            SyncStateControl::STATE_ADD,
            $results[0]->control->getState(),
        );
    }

    public function test_an_entry_added_then_modified_in_one_persisted_window_is_sent_as_an_add(): void
    {
        $this->liveEntries[self::ENTRY_DN] = $this->entry();
        $this->append(ChangeType::Add);
        $this->append(ChangeType::Modify);

        self::assertSame(
            [[SyncStateControl::STATE_ADD, self::ENTRY_DN]],
            $this->projected(),
        );
    }

    public function test_a_changed_entry_is_read_with_the_backlinks_the_request_selects(): void
    {
        $this->liveEntries[self::ENTRY_DN] = $this->entry();
        $this->append(ChangeType::Modify);

        iterator_to_array($this->subject->projectSince(
            0,
            1,
            $this->request()->setAttributes(
                'cn',
                'memberOf',
            ),
            $this->token,
            refresh: false,
        ));

        self::assertSame(
            ['memberof'],
            $this->readWith?->backlinks,
        );
    }

    /**
     * Drives the persist generator through the writer, which polls the queue and feeds the cancellation token.
     */
    private function drive(SyncPersistStreamer $subject): void
    {
        $cancellation = new Cancellation();
        $stream = ResponseStream::streaming(
            $subject->stream(
                0,
                $this->request(),
                $this->token,
                5,
                $cancellation,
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
            new DecodeFailureResponder(
                $this->queue,
                $this->fromConnectionScope(ServerAuthorization::class),
            ),
            new OutOfSequenceResponder(
                $this->queue,
                $this->fromConnectionScope(ServerAuthorization::class),
            ),
        ))->write(
            $stream,
            5,
        );
    }

    private function request(): SearchRequest
    {
        return (new SearchRequest(Filters::present('objectClass')))
            ->base('dc=example,dc=com')
            ->useSubtreeScope();
    }

    private function journalSectionAndUserChanges(): void
    {
        foreach ([ConfigDn::Limits->value, 'cn=a,dc=example,dc=com'] as $index => $dn) {
            $uuid = 'aaaaaaaa-aaaa-4aaa-8aaa-00000000000' . ($index + 1);
            $this->liveEntries[$dn] = $this->entryAt(
                $dn,
                $uuid,
            );
            $this->appendFor(
                ChangeType::Modify,
                $dn,
                $uuid,
            );
        }
    }

    /**
     * @return list<string>
     */
    private function projectedDnsAt(string $base): array
    {
        $results = $this->subject->projectSince(
            0,
            $this->journal->latestSeq(),
            (new SearchRequest(Filters::present('objectClass')))
                ->base($base)
                ->useSubtreeScope(),
            $this->token,
            refresh: false,
        );

        return array_map(
            static fn(SyncResult $result): string => $result->entry->getEntry()->getDn()->toString(),
            iterator_to_array(
                $results,
                false,
            ),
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

    private function append(ChangeType $type): void
    {
        $this->appendFor(
            $type,
            self::ENTRY_DN,
            self::ENTRY_UUID,
        );
    }

    private function appendFor(
        ChangeType $type,
        string $dn,
        string $uuid,
    ): void {
        $this->journal->append(new PendingChange(
            changeType: $type,
            dn: new Dn($dn),
            entryUuid: $uuid,
            authzId: AuthzId::anonymous(),
        ));
    }

    private function appendMove(
        string $from,
        string $to,
        string $uuid = self::ENTRY_UUID,
    ): void {
        $this->journal->append(new PendingChange(
            changeType: ChangeType::ModRdn,
            dn: new Dn($to),
            entryUuid: $uuid,
            authzId: AuthzId::anonymous(),
            previousDn: new Dn($from),
        ));
    }

    private function appendDelete(string $dn): void
    {
        $this->journal->append(new PendingChange(
            changeType: ChangeType::Delete,
            dn: new Dn($dn),
            entryUuid: self::ENTRY_UUID,
            authzId: AuthzId::anonymous(),
            preImage: $this->entryAt(
                $dn,
                self::ENTRY_UUID,
            ),
        ));
    }

    /**
     * A parent added and changed again around a move of the entry under it, returning the parent's entryUUID.
     */
    private function appendNewParentAndChild(): string
    {
        $parent = 'aaaaaaaa-aaaa-4aaa-8aaa-000000000001';
        $this->live(
            'ou=p,dc=example,dc=com',
            $parent,
        );
        $this->live(
            'cn=a,ou=p,dc=example,dc=com',
            self::ENTRY_UUID,
        );
        $this->appendFor(
            ChangeType::Add,
            'ou=p,dc=example,dc=com',
            $parent,
        );
        $this->appendMove(
            'cn=a,dc=example,dc=com',
            'cn=a,ou=p,dc=example,dc=com',
        );
        $this->appendFor(
            ChangeType::Modify,
            'ou=p,dc=example,dc=com',
            $parent,
        );

        return $parent;
    }

    private function live(
        string $dn,
        string $uuid,
        string ...$seeAlso,
    ): void {
        $entry = $this->entryAt(
            $dn,
            $uuid,
        );

        if ($seeAlso !== []) {
            $entry->set(
                'seeAlso',
                ...$seeAlso,
            );
        }
        $this->liveEntries[$dn] = $entry;
    }

    private function liveGroup(
        string $uuid,
        string ...$members,
    ): void {
        $this->liveEntries['cn=staff,dc=example,dc=com'] = Entry::create(
            'cn=staff,dc=example,dc=com',
            [
                'objectClass' => 'groupOfNames',
                'cn' => 'staff',
                'member' => $members,
                'entryUUID' => $uuid,
            ],
        );
    }

    /**
     * @return list<array{int, string}>
     */
    private function projected(): array
    {
        $results = $this->subject->projectSince(
            0,
            $this->journal->latestSeq(),
            $this->request(),
            $this->token,
            refresh: false,
        );
        $projected = [];

        foreach ($results as $result) {
            $projected[] = [
                $result->control->getState(),
                $result->entry->getEntry()->getDn()->toString(),
            ];
        }

        return $projected;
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

    private function entry(): Entry
    {
        return $this->entryAt(
            self::ENTRY_DN,
            self::ENTRY_UUID,
        );
    }

    private function entryAt(
        string $dn,
        string $uuid,
    ): Entry {
        return Entry::create(
            $dn,
            [
                'objectClass' => 'inetOrgPerson',
                'cn' => 'new',
                'entryUUID' => $uuid,
            ],
        );
    }
}
