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

use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;

/**
 * What only a backend keeping linked values as references to entries can answer.
 *
 * In memory storage keeps them as written, so it neither renames them with their target nor refuses a dangling one.
 */
trait LinkedReferenceTestsTrait
{
    use LinkedAttributeTestsTrait;

    public function testAMemberIsReadBackAsTheEntryItNamesIsStored(): void
    {
        $group = $this->seedGroup('link-spelling');

        $this->asAdmin(fn(LdapClient $admin) => $admin->send(Operations::modify(
            $group,
            Change::add('member', 'CN=Admin,  DC=Foo,DC=Bar'),
        )));

        self::assertEqualsCanonicalizing(
            [self::LINKED_USER, self::LINKED_ADMIN],
            $this->membersOf($group),
        );
    }

    public function testAMemberNamingAnEntryThatIsNotStoredIsRefused(): void
    {
        $group = $this->seedGroup('link-missing');
        $this->authenticateAdmin();

        $this->expectOperationCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->ldapClient()->send(Operations::modify(
            $group,
            Change::add('member', 'cn=nobody,dc=foo,dc=bar'),
        ));
    }

    public function testDeletingAMemberDropsItFromTheGroupsNamingIt(): void
    {
        $member = $this->seedReferencedMember('link-deleted-member');
        $group = $this->seedGroup('link-member-deleted', $member);

        $this->asAdmin(fn(LdapClient $admin) => $admin->delete($member));

        self::assertSame(
            [self::LINKED_USER],
            $this->membersOf($group),
        );
    }

    public function testRenamingAMemberShowsItUnderItsNewNameWithoutWritingTheGroup(): void
    {
        $member = $this->seedReferencedMember('link-renamed-member');
        $group = $this->seedGroup('link-member-renamed', $member);
        $before = $this->modifyTimestampOf($group);

        $this->asAdmin(fn(LdapClient $admin) => $admin->rename(
            $member,
            'cn=link-renamed-after',
        ));

        self::assertEqualsCanonicalizing(
            [self::LINKED_USER, 'cn=link-renamed-after,dc=foo,dc=bar'],
            $this->membersOf($group),
        );
        // The group was never written, so a rename cannot be told apart from no change at all by a consumer.
        self::assertSame(
            $before,
            $this->modifyTimestampOf($group),
        );
    }

    public function testAPersonFollowsRenamesOfTheirManagerAndSecretary(): void
    {
        $manager = $this->seedReferencedMember('link-manager');
        $secretary = $this->seedReferencedMember('link-secretary');
        $report = $this->seedReferencedMember('link-report');

        $this->asAdmin(function (LdapClient $admin) use ($manager, $secretary, $report): void {
            $admin->send(Operations::modify(
                $report,
                Change::add(
                    'manager',
                    $manager,
                ),
                Change::add(
                    'secretary',
                    $secretary,
                ),
            ));
            $admin->rename(
                $manager,
                'cn=link-manager-after',
            );
            $admin->rename(
                $secretary,
                'cn=link-secretary-after',
            );
        });
        $entry = $this->ldapClient()->readOrFail($report);

        self::assertSame(
            [
                'cn=link-manager-after,dc=foo,dc=bar',
                'cn=link-secretary-after,dc=foo,dc=bar',
            ],
            [
                $entry->get('manager')?->firstValue(),
                $entry->get('secretary')?->firstValue(),
            ],
        );
    }

    public function testATaggedMemberFollowsARenameOfTheEntryItNames(): void
    {
        $member = $this->seedReferencedMember('link-tagged-renamed');
        $group = $this->seedTaggedGroup(
            'link-tagged-renamed-group',
            $member,
        );

        $this->asAdmin(fn(LdapClient $admin) => $admin->rename(
            $member,
            'cn=link-tagged-renamed-after',
        ));

        self::assertSame(
            ['cn=link-tagged-renamed-after,dc=foo,dc=bar'],
            $this->taggedMembersOf($group),
        );
    }

    public function testDeletingTheEntryATaggedMemberNamesDropsIt(): void
    {
        $member = $this->seedReferencedMember('link-tagged-deleted');
        $group = $this->seedTaggedGroup(
            'link-tagged-deleted-group',
            $member,
        );

        $this->asAdmin(fn(LdapClient $admin) => $admin->delete($member));

        self::assertSame(
            [],
            $this->taggedMembersOf($group),
        );
    }

    public function testATaggedMemberNamingAnEntryThatIsNotStoredIsRefused(): void
    {
        $group = $this->seedGroup('link-tagged-missing');
        $this->authenticateAdmin();

        $this->expectOperationCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->ldapClient()->send(Operations::modify(
            $group,
            Change::add(
                'member;lang-en',
                'cn=nobody,dc=foo,dc=bar',
            ),
        ));
    }

    public function testAMemberWrittenUnderARangeIsRefused(): void
    {
        $group = $this->seedGroup('link-ranged-write');
        $this->authenticateAdmin();

        $this->expectOperationCode(ResultCode::UNDEFINED_ATTRIBUTE_TYPE);

        $this->ldapClient()->send(Operations::modify(
            $group,
            Change::add(
                'member;range=0-1',
                self::LINKED_ADMIN,
            ),
        ));
    }

    public function testRenamingAnEntryKeepsItsLinkIntoItsOwnSubtree(): void
    {
        $this->asAdmin(function (LdapClient $admin): void {
            $admin->create(Entry::fromArray(
                'ou=link-moved-team,dc=foo,dc=bar',
                [
                    'objectClass' => 'organizationalUnit',
                    'ou' => 'link-moved-team',
                ],
            ));
            $admin->create(Entry::fromArray(
                'cn=lead,ou=link-moved-team,dc=foo,dc=bar',
                [
                    'cn' => 'lead',
                    'objectClass' => 'person',
                    'sn' => 'lead',
                ],
            ));
            $admin->send(Operations::modify(
                'ou=link-moved-team,dc=foo,dc=bar',
                Change::add(
                    'seeAlso',
                    'cn=lead,ou=link-moved-team,dc=foo,dc=bar',
                ),
            ));
            $admin->rename(
                'ou=link-moved-team,dc=foo,dc=bar',
                'ou=link-moved-crew',
            );
        });

        self::assertSame(
            ['cn=lead,ou=link-moved-crew,dc=foo,dc=bar'],
            $this->seeAlsoOf('ou=link-moved-crew,dc=foo,dc=bar'),
        );
    }

    public function testRenamingAnEntryKeepsItsLinkToItself(): void
    {
        $this->seedLinkedToItselfAndRenamed(
            'link-self',
            'cn=link-self-renamed',
        );

        self::assertSame(
            ['cn=link-self-renamed,dc=foo,dc=bar'],
            $this->seeAlsoOf('cn=link-self-renamed,dc=foo,dc=bar'),
        );
    }

    public function testAnEntryAddedAtARenamedEntrysOldNameIsNotLinkedInItsPlace(): void
    {
        $this->seedLinkedToItselfAndRenamed(
            'link-old-name',
            'cn=link-new-name',
        );

        $this->seedPerson('link-old-name');

        self::assertSame(
            ['cn=link-new-name,dc=foo,dc=bar'],
            $this->seeAlsoOf('cn=link-new-name,dc=foo,dc=bar'),
        );
    }

    public function testAUniqueMemberFollowsItsTargetsRenameAndKeepsItsUid(): void
    {
        $member = $this->seedReferencedMember('unique-renamed-member');
        $group = $this->seedUniqueGroup(
            'unique-member-renamed',
            $member . "#'0101'B",
        );

        $this->asAdmin(fn(LdapClient $admin) => $admin->rename(
            $member,
            'cn=unique-renamed-after',
        ));

        self::assertSame(
            ["cn=unique-renamed-after,dc=foo,dc=bar#'0101'B"],
            $this->uniqueMembersOf($group),
        );
    }

    public function testAnEntryAddedAtADeletedUniqueMembersDnIsNotNamedByTheGroup(): void
    {
        $member = $this->seedReferencedMember('unique-deleted-member');
        $group = $this->seedUniqueGroup(
            'unique-member-deleted',
            self::LINKED_USER,
            $member . "#'0101'B",
        );
        $held = [];

        $this->asAdmin(fn(LdapClient $admin) => $admin->delete($member));
        $held[] = $this->uniqueMembersOf($group);
        $this->seedReferencedMember('unique-deleted-member');
        $held[] = $this->uniqueMembersOf($group);

        self::assertSame(
            [[self::LINKED_USER], [self::LINKED_USER]],
            $held,
        );
    }

    public function testAUniqueMemberWhoseTailIsNotABitStringNamesAnEntryThatIsNotStored(): void
    {
        $this->authenticateAdmin();

        $this->expectOperationCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->ldapClient()->create(Entry::fromArray(
            'cn=unique-not-a-bit-string,dc=foo,dc=bar',
            [
                'cn' => 'unique-not-a-bit-string',
                'uniqueMember' => self::LINKED_USER . "#'0102'B",
                'objectClass' => 'groupOfUniqueNames',
            ],
        ));
    }

    public function testARenamesPostReadShowsItsLinksIntoItsOwnSubtreeAtTheirNewDNs(): void
    {
        $team = 'ou=link-post-team,dc=foo,dc=bar';
        $lead = 'cn=lead,' . $team;

        $response = $this->asAdmin(function (LdapClient $admin) use ($team, $lead): LdapMessageResponse {
            $admin->create(Entry::fromArray(
                $team,
                [
                    'objectClass' => 'organizationalUnit',
                    'ou' => 'link-post-team',
                ],
            ));
            $admin->create(Entry::fromArray(
                $lead,
                [
                    'cn' => 'lead',
                    'objectClass' => 'person',
                    'sn' => 'lead',
                ],
            ));
            $admin->send(Operations::modify(
                $team,
                Change::add(
                    'seeAlso',
                    $team,
                    $lead,
                ),
            ));

            return $admin->sendAndReceive(
                Operations::rename(
                    $team,
                    'ou=link-post-crew',
                    true,
                ),
                Controls::postRead('seeAlso'),
            );
        });

        self::assertEqualsCanonicalizing(
            [
                'ou=link-post-crew,dc=foo,dc=bar',
                'cn=lead,ou=link-post-crew,dc=foo,dc=bar',
            ],
            $this->postReadOf($response)?->get('seeAlso')?->getValues(),
        );
    }

    public function testARenamedMembersPostReadCarriesItsBackLinks(): void
    {
        $member = $this->seedReferencedMember('link-post-member');
        $group = $this->seedGroup(
            'link-post-group',
            $member,
        );

        $response = $this->asAdmin(fn(LdapClient $admin): LdapMessageResponse => $admin->sendAndReceive(
            Operations::rename(
                $member,
                'cn=link-post-member-renamed',
            ),
            Controls::postRead('memberOf'),
        ));

        self::assertSame(
            [$group],
            $this->postReadOf($response)?->get('memberOf')?->getValues(),
        );
    }

    private function seedLinkedToItselfAndRenamed(
        string $cn,
        string $newRdn,
    ): void {
        $person = $this->seedPerson($cn);

        $this->asAdmin(function (LdapClient $admin) use ($person, $newRdn): void {
            $admin->send(Operations::modify(
                $person,
                Change::add(
                    'seeAlso',
                    $person,
                ),
            ));
            $admin->rename(
                $person,
                $newRdn,
            );
        });
    }

    private function modifyTimestampOf(string $dn): ?string
    {
        return $this->ldapClient()
            ->read($dn, ['modifyTimestamp'])
            ?->get('modifyTimestamp')
            ?->firstValue();
    }

    private function seedTaggedGroup(
        string $cn,
        string $member,
    ): string {
        $dn = "cn={$cn},dc=foo,dc=bar";

        $this->asAdmin(fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            $dn,
            [
                'cn' => $cn,
                'objectClass' => 'groupOfNames',
                'member' => self::LINKED_USER,
                'member;lang-en' => $member,
            ],
        )));

        return $dn;
    }

    /**
     * @return list<string>
     */
    private function taggedMembersOf(string $dn): array
    {
        return array_values(
            $this->ldapClient()
                ->read(
                    $dn,
                    ['member;lang-en'],
                )
                ?->get(
                    'member;lang-en',
                    true,
                )
                ?->getValues() ?? [],
        );
    }

    private function seedReferencedMember(string $cn): string
    {
        $dn = "cn={$cn},dc=foo,dc=bar";

        $this->asAdmin(fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            $dn,
            [
                'cn' => $cn,
                'objectClass' => 'inetOrgPerson',
                'sn' => $cn,
            ],
        )));

        return $dn;
    }
}
