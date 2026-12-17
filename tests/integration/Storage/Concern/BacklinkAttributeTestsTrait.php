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

namespace Tests\Integration\FreeDSx\Ldap\Storage\Concern;

use FreeDSx\Ldap\Control\Sorting\SortingControl;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;

/**
 * The attribute whose values are the entries naming this one.
 */
trait BacklinkAttributeTestsTrait
{
    public function testTheGroupsAnEntryBelongsToAreReadBack(): void
    {
        [$member, $group] = $this->seedBacklinkPair('backlink-read');

        self::assertSame(
            [$group],
            $this->memberOfValues($member),
        );
    }

    public function testAnEntryInNoGroupHasNoBacklink(): void
    {
        $member = $this->seedBacklinkMember('backlink-loner');

        self::assertSame(
            [],
            $this->memberOfValues($member),
        );
    }

    public function testEveryGroupAnEntryBelongsToIsReadBack(): void
    {
        [$member, $group] = $this->seedBacklinkPair('backlink-several');
        $second = $this->seedBacklinkGroup('backlink-several-second', $member);

        self::assertEqualsCanonicalizing(
            [$group, $second],
            $this->memberOfValues($member),
        );
    }

    public function testASliceOfTheGroupsAnEntryBelongsToIsNamedForWhereItStops(): void
    {
        [$member] = $this->seedBacklinkPair('backlink-slice');
        $this->seedBacklinkGroup('backlink-slice-second', $member);
        $this->seedBacklinkGroup('backlink-slice-third', $member);

        $entry = $this->ldapClient()->read($member, ['memberOf;range=1-2']);

        self::assertSame(
            ['memberOf;range=1-*'],
            $this->backlinkNamesOf($entry),
        );
        self::assertCount(
            2,
            $entry?->get('memberOf;range=1-*')?->getValues() ?? [],
        );
    }

    public function testABacklinkIsReturnedUnderItsSchemaName(): void
    {
        [$member] = $this->seedBacklinkPair('backlink-name');

        self::assertSame(
            ['memberOf'],
            $this->backlinkNamesOf($this->ldapClient()->read($member, ['MEMBEROF'])),
        );
    }

    public function testARangeOnABacklinkThatCannotBeServedIsRefused(): void
    {
        [$member] = $this->seedBacklinkPair('backlink-bad-range');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->ldapClient()->read($member, ['memberOf;range=9-2']);
    }

    public function testRemovingAMemberRemovesTheBacklink(): void
    {
        [$member, $group] = $this->seedBacklinkPair('backlink-removed');

        $this->asAdmin(fn(LdapClient $admin) => $admin->send(Operations::modify(
            $group,
            Change::delete('member', $member),
        )));

        self::assertSame(
            [],
            $this->memberOfValues($member),
        );
    }

    public function testDeletingTheGroupRemovesTheBacklink(): void
    {
        [$member, $group] = $this->seedBacklinkPair('backlink-deleted');

        $this->asAdmin(fn(LdapClient $admin) => $admin->delete($group));

        self::assertSame(
            [],
            $this->memberOfValues($member),
        );
    }

    public function testABacklinkIsNotReturnedWithTheUserWildcard(): void
    {
        [$member] = $this->seedBacklinkPair('backlink-wildcard');

        self::assertNull(
            $this->ldapClient()
                ->read($member, ['*'])
                ?->get('memberOf'),
        );
    }

    public function testABacklinkIsReturnedWithTheOperationalWildcard(): void
    {
        [$member, $group] = $this->seedBacklinkPair('backlink-operational');

        $entry = $this->ldapClient()->read($member, ['+']);

        self::assertSame(
            [$group],
            array_values($entry?->get('memberOf')?->getValues() ?? []),
        );
    }

    public function testASearchFindsTheMembersOfAGroup(): void
    {
        [$member, $group] = $this->seedBacklinkPair('backlink-filter');

        self::assertSame(
            [$member],
            $this->searchDns(Filters::equal('memberOf', $group)),
        );
    }

    public function testASearchFindsTheMembersOfAGroupHoweverTheDnIsSpelled(): void
    {
        [$member, $group] = $this->seedBacklinkPair('backlink-spelling');

        self::assertSame(
            [$member],
            $this->searchDns(Filters::equal('memberOf', strtoupper($group))),
        );
    }

    public function testAnAndSearchOnTwoBacklinkEqualitiesReturnsOnlySharedMembers(): void
    {
        $shared = $this->seedBacklinkMember('backlink-two-groups-shared');
        $other = $this->seedBacklinkMember('backlink-two-groups-other');
        $first = $this->seedBacklinkGroup(
            'backlink-two-groups-first',
            $shared,
        );
        $this->asAdmin(fn(LdapClient $admin) => $admin->send(Operations::modify(
            $first,
            Change::add(
                'member',
                $other,
            ),
        )));
        $second = $this->seedBacklinkGroup(
            'backlink-two-groups-second',
            $shared,
        );

        self::assertSame(
            [$shared],
            $this->searchDns(Filters::and(
                Filters::equal(
                    'memberOf',
                    $first,
                ),
                Filters::equal(
                    'memberOf',
                    $second,
                ),
            )),
        );
    }

    public function testAPagedSearchOnBacklinkEqualityReturnsEveryMemberWithoutDuplicates(): void
    {
        $first = $this->seedBacklinkMember('backlink-page-1');
        $second = $this->seedBacklinkMember('backlink-page-2');
        $third = $this->seedBacklinkMember('backlink-page-3');
        $group = $this->seedBacklinkGroup(
            'backlink-page',
            $first,
        );
        $this->asAdmin(fn(LdapClient $admin) => $admin->send(Operations::modify(
            $group,
            Change::add(
                'member',
                $second,
                $third,
            ),
        )));

        $paging = $this->ldapClient()->paging(
            Operations::search(
                Filters::equal(
                    'memberOf',
                    $group,
                ),
                'cn',
            )->base('dc=foo,dc=bar'),
            2,
        );
        $seen = [];

        while ($paging->hasEntries()) {
            foreach ($paging->getEntries() as $entry) {
                $seen[] = $entry->getDn()->toString();
            }
        }

        self::assertEqualsCanonicalizing(
            [
                $first,
                $second,
                $third,
            ],
            $seen,
        );
    }

    public function testRenamingAGroupUpdatesBacklinkSearch(): void
    {
        [$member, $group] = $this->seedBacklinkPair('backlink-rename-search');
        $renamed = 'cn=backlink-rename-search-moved,dc=foo,dc=bar';

        $this->asAdmin(fn(LdapClient $admin) => $admin->send(Operations::rename(
            $group,
            'cn=backlink-rename-search-moved',
        )));

        self::assertSame(
            [$member],
            $this->searchDns(Filters::equal(
                'memberOf',
                $renamed,
            )),
        );
    }

    public function testRenamingAGroupUpdatesBacklinkRead(): void
    {
        [$member, $group] = $this->seedBacklinkPair('backlink-rename-read');
        $renamed = 'cn=backlink-rename-read-moved,dc=foo,dc=bar';

        $this->asAdmin(fn(LdapClient $admin) => $admin->send(Operations::rename(
            $group,
            'cn=backlink-rename-read-moved',
        )));

        self::assertSame(
            [$renamed],
            $this->memberOfValues($member),
        );
    }

    public function testAnApproximateSearchFindsTheMembersOfAGroup(): void
    {
        [$member, $group] = $this->seedBacklinkPair('backlink-approximate');

        self::assertSame(
            [$member],
            $this->searchDns(Filters::approximate(
                'memberOf',
                $group,
            )),
        );
    }

    public function testAnExtensibleMatchFindsAMemberOfEachGroupItBelongsTo(): void
    {
        [$member, $group] = $this->seedBacklinkPair('backlink-extensible');
        $second = $this->seedBacklinkGroup(
            'backlink-extensible-second',
            $member,
        );

        self::assertSame(
            [
                [$member],
                [$member],
            ],
            [
                $this->searchDns(Filters::extensible(
                    'memberOf',
                    $group,
                    null,
                )),
                $this->searchDns(Filters::extensible(
                    'memberOf',
                    $second,
                    null,
                )),
            ],
        );
    }

    public function testAnExtensibleMatchByTheEqualityRuleFindsAMemberOfEachGroupItBelongsTo(): void
    {
        [$member, $group] = $this->seedBacklinkPair('backlink-extensible-rule');
        $second = $this->seedBacklinkGroup(
            'backlink-extensible-rule-second',
            $member,
        );

        self::assertSame(
            [
                [$member],
                [$member],
            ],
            [
                $this->searchDns(Filters::extensible(
                    'memberOf',
                    $group,
                    'distinguishedNameMatch',
                )),
                $this->searchDns(Filters::extensible(
                    'memberOf',
                    $second,
                    'distinguishedNameMatch',
                )),
            ],
        );
    }

    public function testABaseScopeExtensibleMatchFindsAMemberOfEachGroupItBelongsTo(): void
    {
        [$member, $group] = $this->seedBacklinkPair('backlink-extensible-base');
        $second = $this->seedBacklinkGroup(
            'backlink-extensible-base-second',
            $member,
        );

        self::assertSame(
            [
                1,
                1,
            ],
            [
                $this->baseScopeMatches(
                    $member,
                    $group,
                ),
                $this->baseScopeMatches(
                    $member,
                    $second,
                ),
            ],
        );
    }

    public function testAOneLevelSearchFindsTheMembersOfAGroup(): void
    {
        [$member, $group] = $this->seedBacklinkPair('backlink-one-level');

        self::assertSame(
            [$member],
            $this->searchDns(
                Filters::equal(
                    'memberOf',
                    $group,
                ),
                SearchRequest::SCOPE_SINGLE_LEVEL,
            ),
        );
    }

    public function testAOneLevelSearchFindsTheGroupsHoldingAMember(): void
    {
        [$member, $group] = $this->seedBacklinkPair('backlink-one-level-member');

        self::assertSame(
            [$group],
            $this->searchDns(
                Filters::equal(
                    'member',
                    $member,
                ),
                SearchRequest::SCOPE_SINGLE_LEVEL,
            ),
        );
    }

    public function testABaseScopeSearchMatchesOnABacklinkItDidNotAskFor(): void
    {
        [$member, $group] = $this->seedBacklinkPair('backlink-base');

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::equal('memberOf', $group), 'cn')
                ->base($member)
                ->useBaseScope(),
        );

        self::assertCount(1, $entries);
    }

    public function testABaseScopeSearchDoesNotMatchAGroupTheEntryIsNotIn(): void
    {
        [$member] = $this->seedBacklinkPair('backlink-base-miss');

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::equal('memberOf', 'cn=nobody,dc=foo,dc=bar'), 'cn')
                ->base($member)
                ->useBaseScope(),
        );

        self::assertCount(0, $entries);
    }

    public function testComparingABacklinkIsTrueForAGroupTheEntryBelongsTo(): void
    {
        [$member, $group] = $this->seedBacklinkPair('backlink-compare');

        self::assertTrue(
            $this->ldapClient()->compare($member, 'memberOf', $group),
        );
    }

    public function testComparingABacklinkIsFalseForAGroupTheEntryDoesNotBelongTo(): void
    {
        [$member] = $this->seedBacklinkPair('backlink-compare-miss');

        self::assertFalse(
            $this->ldapClient()->compare($member, 'memberOf', 'cn=nobody,dc=foo,dc=bar'),
        );
    }

    public function testABacklinkNarrowsAConjunctionWithAStoredAttribute(): void
    {
        [$member, $group] = $this->seedBacklinkPair('backlink-and');

        self::assertSame(
            [$member],
            $this->searchDns(Filters::and(
                Filters::equal('cn', 'backlink-and'),
                Filters::equal('memberOf', $group),
            )),
        );
    }

    public function testAConjunctionExcludesAnEntryThatIsNotInTheGroup(): void
    {
        $this->seedBacklinkPair('backlink-and-miss');

        self::assertSame(
            [],
            $this->searchDns(Filters::and(
                Filters::equal('cn', 'backlink-and-miss'),
                Filters::equal('memberOf', 'cn=nobody,dc=foo,dc=bar'),
            )),
        );
    }

    public function testAConjunctionExcludesAMemberTheStoredAttributeDoesNotMatch(): void
    {
        [, $group] = $this->seedBacklinkPair('backlink-and-other');

        self::assertSame(
            [],
            $this->searchDns(Filters::and(
                Filters::equal('cn', 'someone-else'),
                Filters::equal('memberOf', $group),
            )),
        );
    }

    public function testABacklinkWidensADisjunctionWithAStoredAttribute(): void
    {
        [$member, $group] = $this->seedBacklinkPair('backlink-or');
        $other = $this->seedBacklinkMember('backlink-or-other');

        self::assertEqualsCanonicalizing(
            [$member, $other],
            $this->searchDns(Filters::or(
                Filters::equal('cn', 'backlink-or-other'),
                Filters::equal('memberOf', $group),
            )),
        );
    }

    public function testANegatedBacklinkExcludesTheMembersOfTheGroup(): void
    {
        [$member, $group] = $this->seedBacklinkPair('backlink-not');
        $other = $this->seedBacklinkMember('backlink-not-other');

        $found = $this->searchDns(Filters::and(
            Filters::or(
                Filters::equal('cn', 'backlink-not'),
                Filters::equal('cn', 'backlink-not-other'),
            ),
            Filters::not(Filters::equal('memberOf', $group)),
        ));

        self::assertNotContains($member, $found);
        self::assertContains($other, $found);
    }

    public function testASearchForAGroupThatHasNoMembersFindsNothing(): void
    {
        $this->authenticateUser();

        self::assertSame(
            [],
            $this->searchDns(Filters::equal('memberOf', 'cn=nobody,dc=foo,dc=bar')),
        );
    }

    public function testASearchForAnAssertionThatIsNotADistinguishedNameFindsNothing(): void
    {
        $this->authenticateUser();

        self::assertSame(
            [],
            $this->searchDns(Filters::equal('memberOf', 'not a dn')),
        );
    }

    public function testASearchFindsAnEntryBelongingToSomeGroup(): void
    {
        [$member] = $this->seedBacklinkPair('backlink-present');

        self::assertContains(
            $member,
            $this->searchDns(Filters::present('memberOf')),
        );
    }

    public function testASearchDoesNotFindAnEntryBelongingToNoGroup(): void
    {
        $member = $this->seedBacklinkMember('backlink-absent');

        self::assertNotContains(
            $member,
            $this->searchDns(Filters::present('memberOf')),
        );
    }

    public function testEveryReadOfABacklinkIgnoresAHolderThatIsNotAGroup(): void
    {
        [$member, $group] = $this->seedBacklinkPair('backlink-person-holder');
        $holder = $this->seedNonGroupHolder(
            'backlink-person-holder-person',
            $member,
        );
        $loner = $this->seedBacklinkMember('backlink-person-holder-loner');
        $this->seedNonGroupHolder(
            'backlink-person-holder-other',
            $loner,
        );

        self::assertSame(
            [
                [$group],
                ['memberOf'],
                false,
                [],
                false,
            ],
            [
                $this->memberOfValues($member),
                $this->backlinkNamesOf($this->ldapClient()->read(
                    $member,
                    ['memberOf;range=0-0'],
                )),
                $this->ldapClient()->compare(
                    $member,
                    'memberOf',
                    $holder,
                ),
                $this->searchDns(Filters::equal(
                    'memberOf',
                    $holder,
                )),
                in_array(
                    $loner,
                    $this->searchDns(Filters::present('memberOf')),
                    true,
                ),
            ],
        );
    }

    public function testWritingABacklinkIsRefused(): void
    {
        $member = $this->seedBacklinkMember('backlink-written');
        $this->authenticateAdmin();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->ldapClient()->send(Operations::modify(
            $member,
            Change::add('memberOf', 'cn=anything,dc=foo,dc=bar'),
        ));
    }

    public function testAddingAnEntryCarryingABacklinkIsRefused(): void
    {
        $this->authenticateAdmin();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->ldapClient()->create(Entry::fromArray(
            'cn=backlink-refused,dc=foo,dc=bar',
            [
                'cn' => 'backlink-refused',
                'objectClass' => 'inetOrgPerson',
                'sn' => 'refused',
                'memberOf' => 'cn=anything,dc=foo,dc=bar',
            ],
        ));
    }

    public function testASortedSearchReadsBackEachEntrysOwnGroups(): void
    {
        $groupsOf = $this->seedScatteredMembers(
            'backlink-sorted-c',
            'backlink-sorted-a',
            'backlink-sorted-b',
        );

        $entries = $this->ldapClient()->search(
            Operations::search(
                Filters::or(
                    Filters::equal(
                        'cn',
                        'backlink-sorted-a',
                    ),
                    Filters::equal(
                        'cn',
                        'backlink-sorted-b',
                    ),
                    Filters::equal(
                        'cn',
                        'backlink-sorted-c',
                    ),
                ),
                'memberOf',
            )
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
            new SortingControl(SortKey::ascending('cn')),
        );
        $read = [];

        foreach ($entries as $entry) {
            $read[$entry->getDn()->toString()] = $entry->get('memberOf')?->getValues() ?? [];
        }

        self::assertSame(
            [
                'cn=backlink-sorted-a,dc=foo,dc=bar',
                'cn=backlink-sorted-b,dc=foo,dc=bar',
                'cn=backlink-sorted-c,dc=foo,dc=bar',
            ],
            array_keys($read),
        );
        self::assertEquals(
            $groupsOf,
            $read,
        );
    }

    /**
     * Members stored apart from one another, each with a group of its own, so a sort returns them with scattered ids.
     *
     * @return array<string, list<string>> Each member's DN, to its group.
     */
    private function seedScatteredMembers(string ...$names): array
    {
        $groupsOf = [];

        foreach ($names as $name) {
            [$member, $group] = $this->seedBacklinkPair($name);
            $this->seedBacklinkMember("{$name}-apart");
            $groupsOf[$member] = [$group];
        }

        return $groupsOf;
    }

    /**
     * @return list<string>
     */
    private function searchDns(
        FilterInterface $filter,
        int $scope = SearchRequest::SCOPE_WHOLE_SUBTREE,
    ): array {
        $found = [];
        $entries = $this->ldapClient()->search(
            Operations::search($filter, 'cn')
                ->base('dc=foo,dc=bar')
                ->setScope($scope),
        );

        foreach ($entries as $entry) {
            $found[] = $entry->getDn()->toString();
        }

        return $found;
    }

    /**
     * How many entries a base read of the member returns for an extensible match on the group.
     */
    private function baseScopeMatches(
        string $member,
        string $group,
    ): int {
        $filter = Filters::extensible(
            'memberOf',
            $group,
            null,
        );

        return $this->ldapClient()
            ->search(
                Operations::search(
                    $filter,
                    'cn',
                )
                    ->base($member)
                    ->useBaseScope(),
            )
            ->count();
    }

    /**
     * @return list<string>
     */
    private function backlinkNamesOf(?Entry $entry): array
    {
        $names = [];

        foreach ($entry?->getAttributes() ?? [] as $attribute) {
            $names[] = $attribute->getDescription();
        }

        return $names;
    }

    /**
     * @return list<string>
     */
    private function memberOfValues(string $dn): array
    {
        return array_values(
            $this->ldapClient()
                ->read($dn, ['memberOf'])
                ?->get('memberOf')
                ?->getValues() ?? [],
        );
    }

    /**
     * A member and a group holding it, both of their own, since the server is shared across the class.
     *
     * @return array{string, string}
     */
    private function seedBacklinkPair(string $name): array
    {
        $member = $this->seedBacklinkMember($name);

        return [
            $member,
            $this->seedBacklinkGroup($name, $member),
        ];
    }

    private function seedBacklinkMember(string $name): string
    {
        $dn = "cn={$name},dc=foo,dc=bar";

        $this->asAdmin(fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            $dn,
            [
                'cn' => $name,
                'objectClass' => 'inetOrgPerson',
                'sn' => $name,
                'userPassword' => 'secret',
            ],
        )));

        return $dn;
    }

    /**
     * A person naming the member from the member attribute it holds through extensibleObject.
     */
    private function seedNonGroupHolder(
        string $name,
        string $member,
    ): string {
        $dn = "cn={$name},dc=foo,dc=bar";

        $this->asAdmin(fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            $dn,
            [
                'cn' => $name,
                'objectClass' => ['inetOrgPerson', 'extensibleObject'],
                'sn' => $name,
                'member' => [$member],
            ],
        )));

        return $dn;
    }

    private function seedBacklinkGroup(
        string $name,
        string $member,
    ): string {
        $dn = "cn={$name}-group,dc=foo,dc=bar";

        $this->asAdmin(fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            $dn,
            [
                'cn' => "{$name}-group",
                'objectClass' => 'groupOfNames',
                'member' => [$member],
            ],
        )));

        return $dn;
    }
}
