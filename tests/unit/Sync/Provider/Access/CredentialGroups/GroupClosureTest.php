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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Policy\AccessPolicySourceInterface;
use FreeDSx\Ldap\Server\AccessControl\Policy\ReloadableAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\AccountMemberships;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicy;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkReach\LinkReach;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkReach\LinkReachInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkReach\NoLinkReach;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ReferenceIntegrityInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ResolvedReferences;
use FreeDSx\Ldap\Server\Backend\Storage\Link\UnresolvedReference;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups\GroupClosure;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups\WatchedGroups;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class GroupClosureTest extends TestCase
{
    use ServerContainerTrait;

    private const BASE = 'dc=foo,dc=bar';

    private const ALICE = 'cn=alice,ou=people,dc=foo,dc=bar';

    private const DENY = 'cn=deny,ou=groups,dc=foo,dc=bar';

    private const TEAM = 'cn=team,ou=groups,dc=foo,dc=bar';

    private const EMPTY = 'cn=empty,ou=groups,dc=foo,dc=bar';

    private const LOOP_A = 'cn=loop-a,ou=groups,dc=foo,dc=bar';

    private const LOOP_B = 'cn=loop-b,ou=groups,dc=foo,dc=bar';

    private const UNIQUE = 'cn=unique,ou=groups,dc=foo,dc=bar';

    private const WIDE = 'cn=wide,ou=groups,dc=foo,dc=bar';

    private InMemoryStorage $storage;

    private ReadBackendInterface $backend;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage(
            Entry::create(
                self::BASE,
                ['objectClass' => ['domain'], 'dc' => ['foo']],
            ),
            Entry::create(
                'ou=people,dc=foo,dc=bar',
                ['objectClass' => ['organizationalUnit'], 'ou' => ['people']],
            ),
            Entry::create(
                'ou=groups,dc=foo,dc=bar',
                ['objectClass' => ['organizationalUnit'], 'ou' => ['groups']],
            ),
            Entry::create(
                self::ALICE,
                ['objectClass' => ['person'], 'cn' => ['alice'], 'sn' => ['alice']],
            ),
            Entry::create(
                self::EMPTY,
                ['objectClass' => ['groupOfNames'], 'cn' => ['empty']],
            ),
            Entry::create(
                self::TEAM,
                ['objectClass' => ['groupOfNames'], 'cn' => ['team'], 'member' => [self::ALICE]],
            ),
            Entry::create(
                self::DENY,
                ['objectClass' => ['groupOfNames'], 'cn' => ['deny'], 'member' => [self::TEAM, self::EMPTY]],
            ),
            Entry::create(
                self::LOOP_A,
                ['objectClass' => ['groupOfNames'], 'cn' => ['loop-a']],
            ),
            Entry::create(
                self::LOOP_B,
                ['objectClass' => ['groupOfNames'], 'cn' => ['loop-b'], 'member' => [self::LOOP_A]],
            ),
            Entry::create(
                self::UNIQUE,
                ['objectClass' => ['groupOfUniqueNames'], 'cn' => ['unique'], 'uniqueMember' => [self::TEAM]],
            ),
        );
        $this->storage->store(EntryFixture::withUuid(Entry::create(
            self::LOOP_A,
            ['objectClass' => ['groupOfNames'], 'cn' => ['loop-a'], 'member' => [self::LOOP_B]],
        )));
        $this->backend = $this->backendFor($this->storage);
    }

    public function test_a_policy_group_and_every_group_nested_in_it_are_watched(): void
    {
        $watched = $this->close(new CredentialPolicy(denyGroups: [new Dn(self::DENY)]));

        self::assertSame(
            [true, true, true, false],
            [
                $watched->isWatched($this->uuidOf(self::DENY)),
                $watched->isWatched($this->uuidOf(self::TEAM)),
                $watched->isWatched($this->uuidOf(self::EMPTY)),
                $watched->isWatched($this->uuidOf(self::ALICE)),
            ],
        );
    }

    public function test_groups_nested_in_a_cycle_are_each_watched_once(): void
    {
        $watched = $this->close(new CredentialPolicy(allowGroups: [new Dn(self::LOOP_A)]));

        self::assertSame(
            [true, true],
            [
                $watched->isWatched($this->uuidOf(self::LOOP_A)),
                $watched->isWatched($this->uuidOf(self::LOOP_B)),
            ],
        );
    }

    public function test_a_missing_group_is_named_without_being_watched(): void
    {
        $missing = 'cn=missing,ou=groups,dc=foo,dc=bar';
        $watched = $this->close(new CredentialPolicy(denyGroups: [new Dn($missing)]));

        self::assertSame(
            [true, false],
            [
                $watched->isNamed(new Dn($missing)),
                $watched->isWatched($this->uuidOf($missing)),
            ],
        );
    }

    public function test_a_policy_group_outside_the_base_is_neither_named_nor_watched(): void
    {
        $watched = $this->close(
            new CredentialPolicy(denyGroups: [new Dn(self::DENY)]),
            base: 'ou=people,dc=foo,dc=bar',
        );

        self::assertSame(
            [false, false],
            [
                $watched->isNamed(new Dn(self::DENY)),
                $watched->isWatched($this->uuidOf(self::DENY)),
            ],
        );
    }

    public function test_a_subtree_is_named_without_being_watched(): void
    {
        $watched = $this->close(new CredentialPolicy(denySubtrees: [new Dn('ou=people,dc=foo,dc=bar')]));

        self::assertSame(
            [true, false],
            [
                $watched->isNamed(new Dn('ou=people,dc=foo,dc=bar')),
                $watched->isWatched($this->uuidOf('ou=people,dc=foo,dc=bar')),
            ],
        );
    }

    public function test_an_administrators_group_without_a_back_link_is_watched_without_its_members(): void
    {
        $watched = $this->close(
            new CredentialPolicy(),
            Subject::group(
                self::UNIQUE,
                'uniqueMember',
            ),
        );

        self::assertSame(
            [true, false, true, []],
            [
                $watched->isWatched($this->uuidOf(self::UNIQUE)),
                $watched->isWatched($this->uuidOf(self::TEAM)),
                $watched->isNamed(new Dn(self::UNIQUE)),
                $watched->nestedBy,
            ],
        );
    }

    public function test_an_administrators_group_is_followed_through_its_nested_groups(): void
    {
        $watched = $this->close(
            new CredentialPolicy(),
            Subject::group(self::DENY),
        );

        self::assertSame(
            [true, true, ['member']],
            [
                $watched->isWatched($this->uuidOf(self::DENY)),
                $watched->isWatched($this->uuidOf(self::TEAM)),
                $watched->nestedBy,
            ],
        );
    }

    public function test_more_groups_at_one_level_than_one_search_names_are_all_watched(): void
    {
        $members = [];

        for ($i = 0; $i < 150; $i++) {
            $members[] = 'cn=sub' . $i . ',ou=groups,dc=foo,dc=bar';
            $this->storage->store(EntryFixture::withUuid(Entry::create(
                'cn=sub' . $i . ',ou=groups,dc=foo,dc=bar',
                ['objectClass' => ['groupOfNames'], 'cn' => ['sub' . $i], 'member' => [self::ALICE]],
            )));
        }
        $this->storage->store(EntryFixture::withUuid(Entry::create(
            self::WIDE,
            ['objectClass' => ['groupOfNames'], 'cn' => ['wide'], 'member' => $members],
        )));
        $this->storage->store(EntryFixture::withUuid(Entry::create(
            'cn=sub149,ou=groups,dc=foo,dc=bar',
            ['objectClass' => ['groupOfNames'], 'cn' => ['sub149'], 'member' => [self::TEAM]],
        )));

        $watched = $this->close(new CredentialPolicy(denyGroups: [new Dn(self::WIDE)]));

        self::assertSame(
            [true, true, true],
            [
                $watched->isWatched($this->uuidOf('cn=sub0,ou=groups,dc=foo,dc=bar')),
                $watched->isWatched($this->uuidOf('cn=sub149,ou=groups,dc=foo,dc=bar')),
                $watched->isWatched($this->uuidOf(self::TEAM)),
            ],
        );
    }

    public function test_access_control_naming_no_administrators_leaves_the_policy_groups(): void
    {
        $subject = $this->subject(new ReloadableAccessControl($this->createStub(AccessControlInterface::class)));

        $watched = $subject->close(
            new CredentialPolicy(denyGroups: [new Dn(self::DENY)]),
            new Dn(self::BASE),
            false,
        );

        self::assertTrue($watched->isWatched($this->uuidOf(self::DENY)));
    }

    public function test_administrators_that_cannot_be_read_are_not_taken_for_none(): void
    {
        $source = $this->createStub(AccessPolicySourceInterface::class);
        $source
            ->method('policy')
            ->willThrowException(new OperationException(
                'unread',
                ResultCode::UNAVAILABLE,
            ));
        $accessControl = $this->accessControl();
        $accessControl->follow($source);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNAVAILABLE);

        $this->subject($accessControl)->close(
            new CredentialPolicy(),
            new Dn(self::BASE),
            false,
        );
    }

    public function test_the_groups_alone_are_read_without_their_members(): void
    {
        $watched = $this->close(new CredentialPolicy(denyGroups: [new Dn(self::DENY)]));

        self::assertSame(
            [null, false],
            [
                $watched->members,
                $watched->joinsOnArrival,
            ],
        );
    }

    public function test_each_kind_of_group_holds_who_is_in_it_nested_groups_included(): void
    {
        $members = $this->close(
            new CredentialPolicy(
                denyGroups: [new Dn(self::DENY)],
                allowGroups: [new Dn(self::LOOP_A)],
            ),
            Subject::group(self::LOOP_B),
            withMembers: true,
        )->members;

        self::assertNotNull($members);
        self::assertSame(
            [
                [true, false, false],
                [true, false, false],
                [false, true, true],
                [false, false, false],
            ],
            [
                self::kindsOf($members->of($this->uuidOf(self::ALICE))),
                self::kindsOf($members->of($this->uuidOf(self::TEAM))),
                self::kindsOf($members->of($this->uuidOf(self::LOOP_B))),
                self::kindsOf($members->of($this->uuidOf(self::DENY))),
            ],
        );
    }

    public function test_an_administrators_group_without_a_back_link_holds_its_tagged_values_but_none_with_a_uid(): void
    {
        $this->storage->store(EntryFixture::withUuid(Entry::create(
            self::UNIQUE,
            [
                'objectClass' => ['groupOfUniqueNames'],
                'cn' => ['unique'],
                'uniqueMember' => [self::TEAM, self::ALICE . "#'0101'B"],
                'uniqueMember;x-site' => [self::LOOP_A],
            ],
        )));

        $members = $this->close(
            new CredentialPolicy(),
            Subject::group(
                self::UNIQUE,
                'uniqueMember',
            ),
            withMembers: true,
        )->members;

        self::assertNotNull($members);
        self::assertSame(
            [true, true, false],
            [
                $members->of($this->uuidOf(self::TEAM))->isAdministrator,
                $members->of($this->uuidOf(self::LOOP_A))->isAdministrator,
                $members->of($this->uuidOf(self::ALICE))->isAdministrator,
            ],
        );
    }

    public function test_a_named_entry_that_is_not_a_group_class_holds_no_one(): void
    {
        $odd = 'cn=odd,ou=groups,dc=foo,dc=bar';
        $this->storage->store(EntryFixture::withUuid(Entry::create(
            $odd,
            ['objectClass' => ['device', 'extensibleObject'], 'cn' => ['odd'], 'member' => [self::ALICE]],
        )));

        $members = $this->close(
            new CredentialPolicy(denyGroups: [new Dn($odd)]),
            withMembers: true,
        )->members;

        self::assertNotNull($members);
        self::assertFalse($members->of($this->uuidOf(self::ALICE))->isDenied);
    }

    public function test_a_store_keeping_values_by_name_lets_an_entry_join_by_arriving_at_one(): void
    {
        self::assertTrue($this->close(
            new CredentialPolicy(denyGroups: [new Dn(self::DENY)]),
            withMembers: true,
        )->joinsOnArrival);
    }

    public function test_no_entry_joins_by_arriving_when_no_group_is_found(): void
    {
        self::assertFalse($this->close(
            new CredentialPolicy(denySubtrees: [new Dn('ou=people,dc=foo,dc=bar')]),
            withMembers: true,
        )->joinsOnArrival);
    }

    public function test_an_entry_joins_by_arriving_where_a_group_found_names_one_not_stored_yet(): void
    {
        self::assertTrue($this->close(
            new CredentialPolicy(denyGroups: [new Dn(self::DENY)]),
            withMembers: true,
            references: $this->parkedUnder(self::TEAM),
        )->joinsOnArrival);
    }

    public function test_no_entry_joins_by_arriving_where_only_a_group_not_found_names_one_not_stored_yet(): void
    {
        self::assertFalse($this->close(
            new CredentialPolicy(denyGroups: [new Dn(self::DENY)]),
            withMembers: true,
            references: $this->parkedUnder(self::LOOP_A),
        )->joinsOnArrival);
    }

    public function test_a_store_that_reads_the_nesting_at_once_takes_the_place_of_the_searches(): void
    {
        $reach = $this->createMock(LinkReachInterface::class);
        $reach
            ->expects(self::once())
            ->method('reachedFrom')
            ->with(
                self::callback(static fn(array $from): bool => ($from[0] ?? null) instanceof Dn
                    && $from[0]->toString() === self::DENY),
                'member',
            )
            ->willReturn(new LinkReach(
                [$this->uuidOf(self::ALICE) => true],
                [$this->uuidOf(self::TEAM) => new Dn(self::TEAM)],
            ));

        $watched = $this->subject(
            $this->accessControl(),
            reach: $reach,
        )->close(
            new CredentialPolicy(denyGroups: [new Dn(self::DENY)]),
            new Dn(self::BASE),
            true,
        );

        self::assertSame(
            [true, true, true, false],
            [
                $watched->members?->of($this->uuidOf(self::ALICE))->isDenied,
                $watched->isWatched($this->uuidOf(self::DENY)),
                $watched->isWatched($this->uuidOf(self::TEAM)),
                $watched->isWatched($this->uuidOf(self::EMPTY)),
            ],
        );
    }

    private function parkedUnder(string $group): ReferenceIntegrityInterface
    {
        $references = $this->createStub(ReferenceIntegrityInterface::class);
        $references
            ->method('isBoundByName')
            ->willReturn(false);
        $references
            ->method('firstUnresolvedReference')
            ->willReturn(new UnresolvedReference(
                new Dn($group),
                'member',
            ));
        $references
            ->method('unresolvedReferences')
            ->willReturnCallback(static fn(Dn $owner): array => $owner->equals(new Dn($group)) ? ['member'] : []);

        return $references;
    }

    private function close(
        CredentialPolicy $policy,
        ?SubjectMatcherInterface $administrators = null,
        string $base = self::BASE,
        bool $withMembers = false,
        ReferenceIntegrityInterface $references = new ResolvedReferences(),
    ): WatchedGroups {
        return $this->subject(
            $this->accessControl($administrators),
            $references,
        )->close(
            $policy,
            new Dn($base),
            $withMembers,
        );
    }

    private function accessControl(?SubjectMatcherInterface $administrators = null): ReloadableAccessControl
    {
        $accessControl = new ReloadableAccessControl(new RuleBasedAccessControl(
            AclRules::fromEmpty()->replaceAdministrators(...array_filter([$administrators])),
        ));
        $accessControl->setBackend($this->backend);

        return $accessControl;
    }

    private function subject(
        ReloadableAccessControl $accessControl,
        ReferenceIntegrityInterface $references = new ResolvedReferences(),
        LinkReachInterface $reach = new NoLinkReach(),
    ): GroupClosure {
        return new GroupClosure(
            $this->backend,
            $accessControl,
            new LinkedAttributes($this->serverOptions()->getSchema()),
            new AttributeTypeSpelling($this->serverOptions()->getSchema()),
            $references,
            $reach,
        );
    }

    /**
     * @return array{bool, bool, bool}
     */
    private static function kindsOf(AccountMemberships $memberships): array
    {
        return [
            $memberships->isDenied,
            $memberships->isAllowed,
            $memberships->isAdministrator,
        ];
    }

    private function uuidOf(string $dn): string
    {
        return (string) EntryFixture::withUuid(Entry::create($dn))->getUuid();
    }
}
