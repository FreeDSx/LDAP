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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Provider\Result;

use FreeDSx\Ldap\Control\Sync\SyncStateControl;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission\SearchResultGateFactory;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\AttributeProjection;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\LinkedLeafWitness;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubject;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Sync\Provider\Access\NoCredentialWithholding;
use FreeDSx\Ldap\Sync\Provider\Access\SyncAudience;
use FreeDSx\Ldap\Sync\Provider\Result\SyncResult;
use FreeDSx\Ldap\Sync\Provider\Result\SyncResultProjector;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use Psr\Log\LogLevel;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class SyncResultProjectorTest extends TestCase
{
    use ServerContainerTrait;

    private const UUID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

    private const HIDDEN = 'ou=hidden,dc=example,dc=com';

    private const NODE = 'cn=node-a,' . ConfigDn::Nodes->value;

    private AccessControlInterface&MockObject $accessControl;

    private FilterEvaluatorInterface&MockObject $filterEvaluator;

    private TokenInterface&MockObject $token;

    private bool $hidden = false;

    private bool $filterMatches = true;

    private ?Entry $evaluated = null;

    private SyncResultProjector $subject;

    private Schema $schema;

    protected function setUp(): void
    {
        $this->accessControl = $this->createMock(AccessControlInterface::class);
        $this->filterEvaluator = $this->createMock(FilterEvaluatorInterface::class);
        $this->token = $this->createMock(TokenInterface::class);

        $this->accessControl
            ->method('isEntryVisible')
            ->willReturnCallback(fn(TokenInterface $token, Entry $entry): bool => !$this->hidden
                && !$entry->getDn()->isDescendantOf(new Dn(self::HIDDEN)));
        $this->filterEvaluator
            ->method('evaluate')
            ->willReturnCallback(function (Entry $entry): bool {
                $this->evaluated = $entry;

                return $this->filterMatches;
            });

        $this->schema = SchemaResource::Core->load();
        $this->subject = new SyncResultProjector(
            accessControl: $this->accessControl,
            filterEvaluator: $this->filterEvaluator,
            linkedLeaves: $this->fromContainer(LinkedLeafWitness::class),
            linked: new LinkedAttributes($this->schema),
        );
    }

    public function test_a_visible_searched_entry_becomes_an_add(): void
    {
        $result = $this->subject->projectSearched(
            $this->entry('cn=a,dc=example,dc=com', self::UUID),
            $this->request(),
            $this->faithful(),
        );

        self::assertNotNull($result);
        self::assertSame(
            SyncStateControl::STATE_ADD,
            $result->control->getState(),
        );
        self::assertSame(
            self::UUID,
            $result->control->decodedUuid(),
        );
    }

    public function test_a_visible_entry_is_shipped_whole_to_a_node_including_sensitive_attributes(): void
    {
        $result = $this->subject->projectSearched(
            $this->entryWithPassword(),
            $this->request(),
            $this->faithful(),
        );

        self::assertNotNull($result);
        self::assertSame(
            '{BCRYPT}$2y$10$abcdefghijklmnopqrstuv',
            $result->entry->getEntry()->get('userPassword')?->firstValue(),
        );
    }

    public function test_an_identity_that_is_not_a_node_is_sent_only_what_its_search_returns(): void
    {
        $request = $this->request();
        $result = $this->subject->projectSearched(
            $this->entryWithPassword(),
            $request,
            $this->searcher($request),
        );

        self::assertNotNull($result);
        self::assertNull($result->entry->getEntry()->get('userPassword'));
        self::assertSame(
            'x',
            $result->entry->getEntry()->get('cn')?->firstValue(),
        );
        self::assertSame(
            self::UUID,
            $result->control->decodedUuid(),
        );
    }

    public function test_an_identity_that_is_not_a_node_is_sent_a_readable_password(): void
    {
        $request = $this->request();
        $result = $this->subject->projectSearched(
            $this->entryWithPassword(),
            $request,
            $this->searcher(
                $request,
                AccessRule::allow(
                    'readable passwords',
                    10,
                    [AccessRight::Read],
                )
                    ->to(AccessSubject::authenticated())
                    ->on(AccessTarget::everyEntry())
                    ->forAttributes('userPassword'),
                AccessRule::allow(
                    'confidential passwords',
                    10,
                    [AccessRight::ReadConfidential],
                )
                    ->to(AccessSubject::authenticated())
                    ->forAttributes('userPassword'),
            ),
        );

        self::assertNotNull($result);
        self::assertSame(
            '{BCRYPT}$2y$10$abcdefghijklmnopqrstuv',
            $result->entry->getEntry()->get('userPassword')?->firstValue(),
        );
    }

    public function test_a_searched_entry_matching_only_on_what_the_identity_cannot_read_is_not_sent(): void
    {
        $request = (new SearchRequest(Filters::present('userPassword')))
            ->base('dc=example,dc=com')
            ->useSubtreeScope();

        self::assertNull($this->subject->projectSearched(
            $this->entryWithPassword(),
            $request,
            $this->searcher($request),
        ));
    }

    public function test_an_identity_that_is_not_a_node_is_keyed_by_the_uuid_it_did_not_select(): void
    {
        $request = $this->request('cn');
        $result = $this->subject->projectSearched(
            $this->entry(
                'cn=a,dc=example,dc=com',
                self::UUID,
            ),
            $request,
            $this->searcher($request),
        );

        self::assertNotNull($result);
        self::assertNull($result->entry->getEntry()->get('entryUUID'));
        self::assertSame(
            self::UUID,
            $result->control->decodedUuid(),
        );
    }

    public function test_an_identity_that_is_not_a_node_is_sent_types_only_when_it_asks(): void
    {
        $request = $this->request('cn')->setAttributesOnly(true);
        $result = $this->subject->projectSearched(
            $this->entry(
                'cn=a,dc=example,dc=com',
                self::UUID,
            ),
            $request,
            $this->searcher($request),
        );

        self::assertNotNull($result);
        self::assertSame(
            [],
            $result->entry->getEntry()->get('cn')?->getValues(),
        );
    }

    public function test_a_searched_entry_is_limited_to_the_requested_attributes(): void
    {
        $result = $this->subject->projectSearched(
            Entry::create(
                'cn=a,dc=example,dc=com',
                [
                    'cn' => 'x',
                    'sn' => 'y',
                    'entryUUID' => self::UUID,
                ],
            ),
            $this->request('cn'),
            $this->faithful(
                null,
                'cn',
            ),
        );

        self::assertNotNull($result);
        self::assertSame(
            ['cn'],
            array_map(
                static fn(Attribute $attribute): string => $attribute->getDescription(),
                $result->entry->getEntry()->getAttributes(),
            ),
        );
        self::assertSame(
            self::UUID,
            $result->control->decodedUuid(),
        );
    }

    public function test_a_searched_entry_is_sent_without_the_attributes_computed_per_read(): void
    {
        $result = $this->subject->projectSearched(
            Entry::create(
                'cn=a,dc=example,dc=com',
                [
                    'cn' => 'x',
                    'entryUUID' => self::UUID,
                    'entryDN' => 'cn=a,dc=example,dc=com',
                    'hasSubordinates' => 'TRUE',
                    'subschemaSubentry' => 'cn=Subschema',
                    'pwdPolicySubentry' => 'cn=policy,dc=example,dc=com',
                ],
            ),
            $this->request(
                '*',
                '+',
            ),
            $this->faithful(
                null,
                '*',
                '+',
            ),
        );

        self::assertNotNull($result);
        self::assertSame(
            [
                'cn',
                'entryUUID',
            ],
            array_map(
                static fn(Attribute $attribute): string => $attribute->getDescription(),
                $result->entry->getEntry()->getAttributes(),
            ),
        );
    }

    public function test_a_searched_entry_is_sent_without_the_attributes_computed_per_read_named_by_oid(): void
    {
        $result = $this->subject->projectSearched(
            Entry::create(
                'cn=a,dc=example,dc=com',
                [
                    'cn' => 'x',
                    'entryUUID' => self::UUID,
                    '1.3.6.1.1.20' => 'cn=a,dc=example,dc=com',
                    '2.5.18.9' => 'TRUE',
                    '2.5.18.10' => 'cn=Subschema',
                ],
            ),
            $this->request(
                '*',
                '+',
            ),
            $this->faithful(
                null,
                '*',
                '+',
            ),
        );

        self::assertNotNull($result);
        self::assertSame(
            [
                'cn',
                'entryUUID',
            ],
            array_map(
                static fn(Attribute $attribute): string => $attribute->getDescription(),
                $result->entry->getEntry()->getAttributes(),
            ),
        );
    }

    public function test_a_searched_entry_hidden_by_acl_is_null(): void
    {
        $this->hidden = true;

        self::assertNull($this->subject->projectSearched(
            $this->entry('cn=a,dc=example,dc=com', self::UUID),
            $this->request(),
            $this->faithful(),
        ));
    }

    public function test_a_searched_node_is_sent_without_the_state_its_binds_recorded(): void
    {
        $result = $this->subject->projectSearched(
            $this->nodeWithBindState(),
            $this->request(
                '*',
                '+',
            ),
            $this->faithful(
                NodeFixture::token(NodeFixture::entry(
                    'edge1',
                    NodeRole::ReadWrite,
                )),
                '*',
                '+',
            ),
        );

        self::assertSame(
            [
                'cn',
                'entryUUID',
                'userPassword',
                'pwdChangedTime',
            ],
            $this->attributeNamesOf($result),
        );
    }

    public function test_a_fetched_node_is_sent_without_the_state_its_binds_recorded(): void
    {
        $result = $this->subject->projectFetched(
            $this->nodeWithBindState(),
            self::UUID,
            false,
            new Dn(self::NODE),
            $this->request(
                '*',
                '+',
            ),
            $this->faithful(
                NodeFixture::token(NodeFixture::entry(
                    'edge1',
                    NodeRole::ReadWrite,
                )),
                '*',
                '+',
            ),
        );

        self::assertSame(
            [
                'cn',
                'entryUUID',
                'userPassword',
                'pwdChangedTime',
            ],
            $this->attributeNamesOf($result),
        );
    }

    public function test_a_searched_node_is_sent_to_a_read_only_node_without_its_password(): void
    {
        $result = $this->subject->projectSearched(
            $this->nodeWithBindState(),
            $this->request(
                '*',
                '+',
            ),
            $this->faithful(
                NodeFixture::token(NodeFixture::entry()),
                '*',
                '+',
            ),
        );

        self::assertSame(
            [
                'cn',
                'entryUUID',
                'pwdChangedTime',
            ],
            $this->attributeNamesOf($result),
        );
    }

    public function test_a_fetched_node_is_sent_to_a_read_only_node_without_its_password(): void
    {
        $result = $this->subject->projectFetched(
            $this->nodeWithBindState(),
            self::UUID,
            false,
            new Dn(self::NODE),
            $this->request(
                '*',
                '+',
            ),
            $this->faithful(
                NodeFixture::token(NodeFixture::entry()),
                '*',
                '+',
            ),
        );

        self::assertSame(
            [
                'cn',
                'entryUUID',
                'pwdChangedTime',
            ],
            $this->attributeNamesOf($result),
        );
    }

    public function test_a_fetched_entry_that_leaves_the_filter_becomes_a_delete(): void
    {
        $this->filterMatches = false;

        $result = $this->subject->projectFetched(
            $this->entry('cn=a,dc=example,dc=com', self::UUID),
            self::UUID,
            false,
            new Dn('cn=a,dc=example,dc=com'),
            $this->request(),
            $this->faithful(),
        );

        self::assertNotNull($result);
        self::assertSame(
            SyncStateControl::STATE_DELETE,
            $result->control->getState(),
        );
    }

    public function test_a_fetched_entry_matching_only_on_what_the_identity_cannot_read_is_deleted(): void
    {
        $request = (new SearchRequest(Filters::present('userPassword')))
            ->base('dc=example,dc=com')
            ->useSubtreeScope();

        self::assertSame(
            'cn=a,ou=people,dc=example,dc=com',
            $this->deletedDnOf($this->subject->projectFetched(
                $this->entryWithPassword(),
                self::UUID,
                false,
                new Dn('cn=a,ou=people,dc=example,dc=com'),
                $request,
                $this->searcher($request),
            )),
        );
    }

    public function test_a_fetched_entry_is_sent_to_an_identity_that_is_not_a_node_as_its_search_returns_it(): void
    {
        $request = $this->request();
        $result = $this->subject->projectFetched(
            $this->entryWithPassword(),
            self::UUID,
            false,
            new Dn('cn=a,dc=example,dc=com'),
            $request,
            $this->searcher($request),
        );

        self::assertNotNull($result);
        self::assertSame(
            SyncStateControl::STATE_MODIFY,
            $result->control->getState(),
        );
        self::assertNull($result->entry->getEntry()->get('userPassword'));
    }

    public function test_a_fetched_entry_that_leaves_the_filter_is_named_by_its_last_visible_dn(): void
    {
        $this->filterMatches = false;

        self::assertSame(
            'cn=a,ou=people,dc=example,dc=com',
            $this->deletedDnOf($this->subject->projectFetched(
                $this->entry('cn=a,ou=staff,dc=example,dc=com', self::UUID),
                self::UUID,
                false,
                new Dn('cn=a,ou=people,dc=example,dc=com'),
                $this->request(),
                $this->faithful(),
            )),
        );
    }

    public function test_a_fetched_entry_that_leaves_the_filter_without_a_visible_dn_is_named_where_it_is_now(): void
    {
        $this->filterMatches = false;

        self::assertSame(
            'cn=a,ou=staff,dc=example,dc=com',
            $this->deletedDnOf($this->subject->projectFetched(
                $this->entry('cn=a,ou=staff,dc=example,dc=com', self::UUID),
                self::UUID,
                false,
                null,
                $this->request(),
                $this->faithful(),
            )),
        );
    }

    public function test_a_fetched_entry_is_judged_with_the_back_links_the_filter_names(): void
    {
        $this->fromContainer(InMemoryStorage::class)->store(Entry::create(
            'cn=staff,dc=example,dc=com',
            [
                'objectClass' => 'groupOfNames',
                'cn' => 'staff',
                'member' => 'cn=a,dc=example,dc=com',
                'entryUUID' => 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
            ],
        ));

        $this->subject->projectFetched(
            $this->entry(
                'cn=a,dc=example,dc=com',
                self::UUID,
            ),
            self::UUID,
            false,
            new Dn('cn=a,dc=example,dc=com'),
            (new SearchRequest(Filters::equal(
                'memberOf',
                'cn=staff,dc=example,dc=com',
            )))->base('dc=example,dc=com'),
            $this->faithful(),
        );

        self::assertSame(
            ['cn=staff,dc=example,dc=com'],
            $this->evaluated?->get('memberOf')?->getValues(),
        );
    }

    public function test_a_changed_entry_is_read_with_every_attribute_and_linked_value(): void
    {
        $projection = $this->subject->fetchProjectionFor($this->request());

        self::assertNull($projection->attributes);
        self::assertNull($projection->linkCap);
    }

    public function test_a_changed_entry_is_read_with_the_backlinks_the_request_selects(): void
    {
        self::assertSame(
            ['memberof'],
            $this->subject->fetchProjectionFor($this->request(
                'cn',
                'memberOf',
            ))->backlinks,
        );
    }

    public function test_a_changed_entry_is_read_without_the_backlinks_the_request_leaves_out(): void
    {
        self::assertSame(
            [],
            $this->subject->fetchProjectionFor($this->request('*'))->backlinks,
        );
    }

    public function test_an_entry_is_visible_at_a_dn_the_access_rules_allow(): void
    {
        self::assertSame(
            [true, false],
            [
                $this->subject->isVisibleAt(
                    $this->token,
                    new Dn('cn=a,dc=example,dc=com'),
                ),
                $this->subject->isVisibleAt(
                    $this->token,
                    new Dn('cn=a,ou=hidden,dc=example,dc=com'),
                ),
            ],
        );
    }

    public function test_an_entry_hidden_now_is_deleted_at_its_last_visible_dn(): void
    {
        self::assertSame(
            'cn=a,ou=people,dc=example,dc=com',
            $this->deletedDnOf($this->subject->projectFetched(
                $this->entry('cn=a,ou=hidden,dc=example,dc=com', self::UUID),
                self::UUID,
                false,
                new Dn('cn=a,ou=people,dc=example,dc=com'),
                $this->request(),
                $this->faithful(),
            )),
        );
    }

    public function test_an_entry_hidden_now_that_was_never_visible_sends_nothing(): void
    {
        self::assertNull($this->subject->projectFetched(
            $this->entry('cn=a,ou=hidden,dc=example,dc=com', self::UUID),
            self::UUID,
            true,
            null,
            $this->request(),
            $this->faithful(),
        ));
    }

    public function test_an_entry_that_left_is_deleted_at_its_last_visible_dn(): void
    {
        self::assertSame(
            'cn=a,ou=people,dc=example,dc=com',
            $this->deletedDnOf($this->subject->projectLeft(
                self::UUID,
                new Dn('cn=a,ou=people,dc=example,dc=com'),
            )),
        );
    }

    public function test_an_entry_that_left_without_a_visible_dn_sends_nothing(): void
    {
        self::assertNull($this->subject->projectLeft(
            self::UUID,
            null,
        ));
    }

    public function test_a_fetched_modify_is_projected_as_a_modify(): void
    {
        $result = $this->subject->projectFetched(
            $this->entry('cn=a,dc=example,dc=com', self::UUID),
            self::UUID,
            false,
            new Dn('cn=a,dc=example,dc=com'),
            $this->request(),
            $this->faithful(),
        );

        self::assertNotNull($result);
        self::assertSame(
            SyncStateControl::STATE_MODIFY,
            $result->control->getState(),
        );
    }

    public function test_a_fetched_add_is_projected_as_an_add(): void
    {
        $result = $this->subject->projectFetched(
            $this->entry('cn=a,dc=example,dc=com', self::UUID),
            self::UUID,
            true,
            new Dn('cn=a,dc=example,dc=com'),
            $this->request(),
            $this->faithful(),
        );

        self::assertNotNull($result);
        self::assertSame(
            SyncStateControl::STATE_ADD,
            $result->control->getState(),
        );
    }

    public function test_a_visible_delete_with_a_pre_image_becomes_a_delete(): void
    {
        $result = $this->subject->projectDeleted(
            $this->deleteChange($this->entry(
                'cn=a,dc=example,dc=com',
                self::UUID,
            )),
            new Dn('cn=a,dc=example,dc=com'),
            false,
            $this->request(),
            $this->faithful(),
        );

        self::assertNotNull($result);
        self::assertSame(
            SyncStateControl::STATE_DELETE,
            $result->control->getState(),
        );
    }

    public function test_a_delete_is_named_by_its_last_visible_dn(): void
    {
        self::assertSame(
            'cn=a,ou=people,dc=example,dc=com',
            $this->deletedDnOf($this->subject->projectDeleted(
                $this->deleteChange($this->entry('cn=a,dc=example,dc=com', self::UUID)),
                new Dn('cn=a,ou=people,dc=example,dc=com'),
                false,
                $this->request(),
                $this->faithful(),
            )),
        );
    }

    public function test_a_delete_without_a_visible_dn_is_null(): void
    {
        self::assertNull($this->subject->projectDeleted(
            $this->deleteChange($this->entry('cn=a,dc=example,dc=com', self::UUID)),
            null,
            true,
            $this->request(),
            $this->faithful(),
        ));
    }

    public function test_a_delete_matching_only_on_what_the_identity_cannot_read_is_withheld(): void
    {
        $request = (new SearchRequest(Filters::present('userPassword')))
            ->base('dc=example,dc=com')
            ->useSubtreeScope();

        self::assertNull($this->subject->projectDeleted(
            $this->deleteChange($this->entryWithPassword()),
            new Dn('cn=a,dc=example,dc=com'),
            false,
            $request,
            $this->searcher($request),
        ));
    }

    public function test_a_delete_matching_on_what_the_identity_can_read_is_sent(): void
    {
        $request = $this->request();

        self::assertSame(
            'cn=a,dc=example,dc=com',
            $this->deletedDnOf($this->subject->projectDeleted(
                $this->deleteChange($this->entryWithPassword()),
                new Dn('cn=a,dc=example,dc=com'),
                false,
                $request,
                $this->searcher($request),
            )),
        );
    }

    public function test_a_delete_is_announced_when_the_filter_rests_on_linked_values(): void
    {
        $this->filterMatches = false;

        $result = $this->subject->projectDeleted(
            $this->deleteChange($this->entry(
                'cn=a,dc=example,dc=com',
                self::UUID,
            )),
            new Dn('cn=a,dc=example,dc=com'),
            false,
            (new SearchRequest(Filters::equal('member', 'cn=a,dc=example,dc=com')))
                ->base('dc=example,dc=com')
                ->useSubtreeScope(),
            $this->faithful(),
        );

        self::assertNotNull($result);
        self::assertSame(
            SyncStateControl::STATE_DELETE,
            $result->control->getState(),
        );
    }

    public function test_a_delete_is_announced_when_the_filter_names_a_supertype_of_linked_attributes(): void
    {
        $this->filterMatches = false;

        $result = $this->subject->projectDeleted(
            $this->deleteChange($this->entry(
                'cn=a,dc=example,dc=com',
                self::UUID,
            )),
            new Dn('cn=a,dc=example,dc=com'),
            false,
            (new SearchRequest(Filters::equal(
                'distinguishedName',
                'cn=a,dc=example,dc=com',
            )))
                ->base('dc=example,dc=com')
                ->useSubtreeScope(),
            $this->faithful(),
        );

        self::assertNotNull($result);
        self::assertSame(
            SyncStateControl::STATE_DELETE,
            $result->control->getState(),
        );
    }

    public function test_a_delete_the_filter_excludes_is_still_withheld(): void
    {
        $this->filterMatches = false;

        self::assertNull($this->subject->projectDeleted(
            $this->deleteChange($this->entry('cn=a,dc=example,dc=com', self::UUID)),
            new Dn('cn=a,dc=example,dc=com'),
            false,
            $this->request(),
            $this->faithful(),
        ));
    }

    public function test_a_delete_after_an_earlier_change_is_sent_whatever_its_pre_image(): void
    {
        $this->filterMatches = false;

        self::assertSame(
            'cn=a,dc=example,dc=com',
            $this->deletedDnOf($this->subject->projectDeleted(
                $this->deleteChange($this->entry('cn=a,dc=example,dc=com', self::UUID)),
                new Dn('cn=a,dc=example,dc=com'),
                true,
                $this->request(),
                $this->faithful(),
            )),
        );
    }

    public function test_a_delete_without_a_pre_image_is_null(): void
    {
        self::assertNull($this->subject->projectDeleted(
            $this->deleteChange(null),
            new Dn('cn=a,dc=example,dc=com'),
            false,
            $this->request(),
            $this->faithful(),
        ));
    }

    public function test_a_malformed_uuid_is_logged_and_skipped(): void
    {
        $logger = $this->createMock(LoggerInterface::class);
        $logger
            ->expects($this->once())
            ->method('log')
            ->with(
                LogLevel::WARNING,
                ServerEvent::SyncEntrySkipped->messageTemplate(),
                self::callback(fn(array $context): bool => ($context['dn'] ?? null) === 'cn=a,dc=example,dc=com'),
            );

        $subject = new SyncResultProjector(
            accessControl: $this->accessControl,
            filterEvaluator: $this->filterEvaluator,
            linkedLeaves: $this->fromContainer(LinkedLeafWitness::class),
            eventLogger: new EventLogger($logger, EventLogPolicy::default()),
        );

        self::assertNull($subject->projectSearched(
            $this->entry('cn=a,dc=example,dc=com', 'not-a-uuid'),
            $this->request(),
            $this->faithful(),
        ));
    }

    private function faithful(
        ?TokenInterface $token = null,
        string ...$attributes,
    ): SyncAudience {
        $request = $this->request(...$attributes);

        return SyncAudience::node(
            $token ?? $this->token,
            AttributeProjection::forRequest(
                $request->getAttributes(),
                $request->getAttributesOnly(),
                $this->schema,
            ),
            new NoCredentialWithholding(),
        );
    }

    private function searcher(
        SearchRequest $request,
        AccessRule ...$rules,
    ): SyncAudience {
        $token = BindToken::fromDn('cn=user,dc=example,dc=com');
        $options = TestServerOptions::defaults();
        TestServerOptions::addRules(
            $options,
            ...$rules,
        );

        return SyncAudience::searcher(
            $token,
            $this->fromContainer(
                SearchResultGateFactory::class,
                options: $options,
            )->forRequest(
                $request,
                $token,
            ),
        );
    }

    private function entryWithPassword(): Entry
    {
        return Entry::create(
            'cn=a,dc=example,dc=com',
            [
                'cn' => 'x',
                'userPassword' => '{BCRYPT}$2y$10$abcdefghijklmnopqrstuv',
                'entryUUID' => self::UUID,
            ],
        );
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

    private function nodeWithBindState(): Entry
    {
        return Entry::create(
            self::NODE,
            [
                'cn' => 'node-a',
                'entryUUID' => self::UUID,
                'userPassword' => '{BCRYPT}$2y$10$abcdefghijklmnopqrstuv',
                'pwdChangedTime' => '20261201000000Z',
                'pwdFailureTime' => '20261212000000Z',
                'pwdAccountLockedTime' => '20261212000000Z',
                'pwdGraceUseTime' => '20261212000000Z',
                'pwdLastSuccess' => '20261212000000Z',
            ],
        );
    }

    /**
     * @return list<string>
     */
    private function attributeNamesOf(?SyncResult $result): array
    {
        self::assertNotNull($result);

        return array_values(array_map(
            static fn(Attribute $attribute): string => $attribute->getName(),
            $result->entry->getEntry()->getAttributes(),
        ));
    }

    private function deleteChange(?Entry $preImage): PendingChange
    {
        return new PendingChange(
            changeType: ChangeType::Delete,
            dn: new Dn('cn=a,dc=example,dc=com'),
            entryUuid: self::UUID,
            authzId: AuthzId::anonymous(),
            preImage: $preImage,
        );
    }

    private function deletedDnOf(?SyncResult $result): ?string
    {
        if ($result === null || !$result->control->isDelete()) {
            return null;
        }

        return $result->entry->getEntry()->getDn()->toString();
    }

    private function request(string ...$attributes): SearchRequest
    {
        return (new SearchRequest(Filters::present('objectClass'), ...$attributes))
            ->base('dc=example,dc=com')
            ->useSubtreeScope();
    }
}
