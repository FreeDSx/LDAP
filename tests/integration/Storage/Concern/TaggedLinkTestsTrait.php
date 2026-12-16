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
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;

use function array_keys;
use function array_values;
use function ksort;
use function strtolower;

/**
 * Values of a linked attribute kept under a description carrying options, such as member;lang-en (RFC 4512 2.5.3).
 */
trait TaggedLinkTestsTrait
{
    public function testAnOptionlessFilterMatchesAGroupHoldingOnlyATaggedMember(): void
    {
        $member = $this->seedTaggedLinkPerson('tagged-filter-member');
        $group = $this->seedTaggedLinkGroup(
            'tagged-filter-group',
            ['member;lang-en' => $member],
        );

        self::assertSame(
            [
                'equality' => true,
                'presence' => true,
                'negated' => false,
            ],
            [
                'equality' => $this->taggedLinkMatches(
                    $group,
                    Filters::equal(
                        'member',
                        $member,
                    ),
                ),
                'presence' => $this->taggedLinkMatches(
                    $group,
                    Filters::present('member'),
                ),
                'negated' => $this->taggedLinkMatches(
                    $group,
                    Filters::not(Filters::equal(
                        'member',
                        $member,
                    )),
                ),
            ],
        );
    }

    public function testAnOptionlessUniqueMemberFilterMatchesAGroupHoldingOnlyATaggedValue(): void
    {
        $member = $this->seedTaggedLinkPerson('tagged-unique-member');
        $group = 'cn=tagged-unique-group,dc=foo,dc=bar';

        $this->asAdmin(fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            $group,
            [
                'cn' => 'tagged-unique-group',
                'objectClass' => 'groupOfUniqueNames',
                'uniqueMember' => 'cn=user,dc=foo,dc=bar',
                'uniqueMember;lang-en' => $member . "#'0101'B",
            ],
        )));

        self::assertSame(
            [
                'with the uid' => true,
                'without it' => false,
            ],
            [
                'with the uid' => $this->taggedLinkMatches(
                    $group,
                    Filters::equal(
                        'uniqueMember',
                        $member . "#'0101'B",
                    ),
                ),
                'without it' => $this->taggedLinkMatches(
                    $group,
                    Filters::equal(
                        'uniqueMember',
                        $member,
                    ),
                ),
            ],
        );
    }

    public function testATaggedFilterMatchesOnlyTheDescriptionsCarryingEachOfItsOptions(): void
    {
        $member = $this->seedTaggedLinkPerson('tagged-options-member');
        $plain = $this->seedTaggedLinkGroup(
            'tagged-options-plain',
            ['member' => $member],
        );
        $other = $this->seedTaggedLinkGroup(
            'tagged-options-other',
            ['member;lang-de' => $member],
        );
        $tagged = $this->seedTaggedLinkGroup(
            'tagged-options-tagged',
            ['member;lang-en' => $member],
        );
        $more = $this->seedTaggedLinkGroup(
            'tagged-options-more',
            ['member;x-foo;lang-en' => $member],
        );
        $filter = Filters::equal(
            'member;LANG-EN',
            $member,
        );

        self::assertSame(
            [
                $plain => false,
                $other => false,
                $tagged => true,
                $more => true,
            ],
            [
                $plain => $this->taggedLinkMatches(
                    $plain,
                    $filter,
                ),
                $other => $this->taggedLinkMatches(
                    $other,
                    $filter,
                ),
                $tagged => $this->taggedLinkMatches(
                    $tagged,
                    $filter,
                ),
                $more => $this->taggedLinkMatches(
                    $more,
                    $filter,
                ),
            ],
        );
    }

    public function testATaggedPresenceFilterMatchesOnlyAGroupHoldingTheDescription(): void
    {
        $member = $this->seedTaggedLinkPerson('tagged-presence-member');
        $plain = $this->seedTaggedLinkGroup(
            'tagged-presence-plain',
            ['member' => $member],
        );
        $tagged = $this->seedTaggedLinkGroup(
            'tagged-presence-tagged',
            ['member;lang-en' => $member],
        );

        self::assertSame(
            [false, true],
            [
                $this->taggedLinkMatches(
                    $plain,
                    Filters::present('member;lang-en'),
                ),
                $this->taggedLinkMatches(
                    $tagged,
                    Filters::present('member;lang-en'),
                ),
            ],
        );
    }

    public function testAGroupNamingAnEntryUnderTwoDescriptionsIsAmongItsGroupsOnce(): void
    {
        $member = $this->seedTaggedLinkPerson('tagged-backlink-member');
        $both = $this->seedTaggedLinkGroup(
            'tagged-backlink-both',
            [
                'member' => $member,
                'member;lang-en' => $member,
            ],
        );
        $tagged = $this->seedTaggedLinkGroup(
            'tagged-backlink-tagged',
            ['member;lang-en' => $member],
        );

        $groups = array_values(
            $this->ldapClient()
                ->read(
                    $member,
                    ['memberOf'],
                )
                ?->get('memberOf')
                ?->getValues() ?? [],
        );

        self::assertEqualsCanonicalizing(
            [$both, $tagged],
            $groups,
        );
        self::assertTrue($this->taggedLinkMatches(
            $member,
            Filters::equal(
                'memberOf',
                $tagged,
            ),
        ));
    }

    public function testATaggedMemberIsReturnedUnderItsOwnDescription(): void
    {
        $plain = $this->seedTaggedLinkPerson('tagged-read-plain');
        $member = $this->seedTaggedLinkPerson('tagged-read-member');
        $group = $this->seedTaggedLinkGroup(
            'tagged-read-group',
            [
                'member' => $plain,
                'member;lang-en' => $member,
            ],
        );

        self::assertSame(
            [
                'every description' => [
                    'member' => [$plain],
                    'member;lang-en' => [$member],
                ],
                'the tagged description' => [
                    'member;lang-en' => [$member],
                ],
            ],
            [
                'every description' => $this->taggedLinkValuesOf(
                    $group,
                    'member',
                ),
                'the tagged description' => $this->taggedLinkValuesOf(
                    $group,
                    'member;lang-en',
                ),
            ],
        );
    }

    public function testModifyingATaggedMemberLeavesThePlainOneAlone(): void
    {
        $member = $this->seedTaggedLinkPerson('tagged-modify-member');
        $group = $this->seedTaggedLinkGroup(
            'tagged-modify-group',
            ['member' => $member],
        );

        $this->asAdmin(fn(LdapClient $admin) => $admin->send(Operations::modify(
            $group,
            Change::add(
                'member;lang-en',
                $member,
            ),
        )));
        $added = $this->taggedLinkValuesOf(
            $group,
            'member',
        );

        $this->asAdmin(fn(LdapClient $admin) => $admin->send(Operations::modify(
            $group,
            Change::delete(
                'member;lang-en',
                $member,
            ),
        )));

        self::assertSame(
            [
                [
                    'member' => [$member],
                    'member;lang-en' => [$member],
                ],
                ['member' => [$member]],
            ],
            [
                $added,
                $this->taggedLinkValuesOf(
                    $group,
                    'member',
                ),
            ],
        );
    }

    public function testAPlainMemberIsAddedBesideTheSameMemberHeldUnderATaggedDescription(): void
    {
        $member = $this->seedTaggedLinkPerson('tagged-add-plain-member');
        $group = $this->seedTaggedLinkGroup(
            'tagged-add-plain-group',
            ['member;lang-en' => $member],
        );

        $this->asAdmin(fn(LdapClient $admin) => $admin->send(Operations::modify(
            $group,
            Change::add(
                'member',
                $member,
            ),
        )));

        self::assertSame(
            [
                'member' => [$member],
                'member;lang-en' => [$member],
            ],
            $this->taggedLinkValuesOf(
                $group,
                'member',
            ),
        );
    }

    public function testDeletingAPlainMemberHeldOnlyUnderATaggedDescriptionIsRefused(): void
    {
        $member = $this->seedTaggedLinkPerson('tagged-delete-plain-member');
        $group = $this->seedTaggedLinkGroup(
            'tagged-delete-plain-group',
            [
                'member' => 'cn=user,dc=foo,dc=bar',
                'member;lang-en' => $member,
            ],
        );
        $this->authenticateAdmin();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::NO_SUCH_ATTRIBUTE);

        $this->ldapClient()->send(Operations::modify(
            $group,
            Change::delete(
                'member',
                $member,
            ),
        ));
    }

    public function testACompareOnATaggedDescriptionIsAnsweredByTheValuesCarryingItsOptions(): void
    {
        $member = $this->seedTaggedLinkPerson('tagged-compare-member');
        $group = $this->seedTaggedLinkGroup(
            'tagged-compare-group',
            ['member;lang-en' => $member],
        );
        $client = $this->ldapClient();

        self::assertSame(
            [
                'the description holding it' => true,
                'another description' => false,
            ],
            [
                'the description holding it' => $client->compare(
                    $group,
                    'member;lang-en',
                    $member,
                ),
                'another description' => $client->compare(
                    $group,
                    'member;lang-de',
                    $member,
                ),
            ],
        );
    }

    public function testATaggedSupertypeFilterMatchesOnlyTaggedLinkedValues(): void
    {
        $member = $this->seedTaggedLinkPerson('tagged-supertype-member');
        $plain = $this->seedTaggedLinkGroup(
            'tagged-supertype-plain',
            ['member' => $member],
        );
        $tagged = $this->seedTaggedLinkGroup(
            'tagged-supertype-tagged',
            ['member;lang-en' => $member],
        );
        $filter = Filters::equal(
            'distinguishedName;lang-en',
            $member,
        );

        self::assertSame(
            [false, true],
            [
                $this->taggedLinkMatches(
                    $plain,
                    $filter,
                ),
                $this->taggedLinkMatches(
                    $tagged,
                    $filter,
                ),
            ],
        );
    }

    public function testSortingByAMemberOrdersByTaggedValuesToo(): void
    {
        $first = $this->seedTaggedLinkPerson('tagged-sort-a-person');
        $last = $this->seedTaggedLinkPerson('tagged-sort-z-person');
        $plain = $this->seedTaggedLinkGroup(
            'tagged-sort-plain',
            ['member' => $last],
        );
        $tagged = $this->seedTaggedLinkGroup(
            'tagged-sort-tagged',
            ['member;lang-en' => $first],
        );

        $entries = $this->ldapClient()->search(
            Operations::search(
                Filters::or(
                    Filters::equal(
                        'cn',
                        'tagged-sort-plain',
                    ),
                    Filters::equal(
                        'cn',
                        'tagged-sort-tagged',
                    ),
                ),
                '1.1',
            )
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
            new SortingControl(SortKey::ascending(
                'member',
                'distinguishedNameMatch',
            )),
        );
        $sorted = [];

        foreach ($entries as $entry) {
            $sorted[] = $entry->getDn()->toString();
        }

        self::assertSame(
            [$tagged, $plain],
            $sorted,
        );
    }

    public function testATaggedMemberIsReadASliceAtATime(): void
    {
        $first = $this->seedTaggedLinkPerson('tagged-slice-first');
        $second = $this->seedTaggedLinkPerson('tagged-slice-second');
        $group = $this->seedTaggedLinkGroup(
            'tagged-slice-group',
            ['member;lang-en' => [$first, $second]],
        );

        $head = $this->taggedLinkValuesOf(
            $group,
            'member;lang-en;range=0-0',
        );
        $tail = $this->taggedLinkValuesOf(
            $group,
            'member;lang-en;range=1-*',
        );

        self::assertSame(
            [
                ['member;lang-en;range=0-0'],
                ['member;lang-en;range=1-*'],
            ],
            [
                array_keys($head),
                array_keys($tail),
            ],
        );
        self::assertEqualsCanonicalizing(
            [$first, $second],
            [
                ...$head['member;lang-en;range=0-0'],
                ...$tail['member;lang-en;range=1-*'],
            ],
        );
    }

    /**
     * A person of its own per test, so a group naming it is the only one that does.
     */
    private function seedTaggedLinkPerson(string $cn): string
    {
        $dn = "cn={$cn},dc=foo,dc=bar";

        $this->asAdmin(fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            $dn,
            [
                'cn' => $cn,
                'sn' => $cn,
                'objectClass' => 'inetOrgPerson',
            ],
        )));

        return $dn;
    }

    /**
     * @param array<string, string|list<string>> $members
     */
    private function seedTaggedLinkGroup(
        string $cn,
        array $members,
    ): string {
        $dn = "cn={$cn},dc=foo,dc=bar";

        $this->asAdmin(fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            $dn,
            [
                'cn' => $cn,
                'objectClass' => 'groupOfNames',
                ...$members,
            ],
        )));

        return $dn;
    }

    /**
     * Searched over the subtree rather than read at the base, so the filter is answered by the store's own query.
     */
    private function taggedLinkMatches(
        string $dn,
        FilterInterface $filter,
    ): bool {
        $entries = $this->ldapClient()->search(
            Operations::search(
                $filter,
                '1.1',
            )
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        foreach ($entries as $entry) {
            if ($entry->getDn()->normalizedString() === strtolower($dn)) {
                return true;
            }
        }

        return false;
    }

    /**
     * The values read back, keyed by the description each came back under.
     *
     * @return array<string, list<string>>
     */
    private function taggedLinkValuesOf(
        string $dn,
        string $attribute,
    ): array {
        $values = [];
        $entry = $this->ldapClient()->read(
            $dn,
            [$attribute],
        );

        foreach ($entry?->getAttributes() ?? [] as $read) {
            $values[$read->getDescription()] = array_values($read->getValues());
        }
        ksort($values);

        return $values;
    }
}
