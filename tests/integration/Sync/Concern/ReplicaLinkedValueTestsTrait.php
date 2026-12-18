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

namespace Tests\Integration\FreeDSx\Ldap\Sync\Concern;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operations;

/**
 * Group member values on the replica following the entries they name through renames and recreation.
 */
trait ReplicaLinkedValueTestsTrait
{
    private const RECREATED_MEMBER_CHANGES = __DIR__ . '/../../../resources/changes/replica-recreated-member.ldif';

    private const RECREATED_UNIQUE_MEMBER_CHANGES = __DIR__
        . '/../../../resources/changes/replica-recreated-unique-member.ldif';

    public function test_a_group_keeps_a_member_the_provider_renames(): void
    {
        $member = 'cn=teammate,ou=people,dc=foo,dc=bar';
        $renamed = 'cn=renamedmate,ou=people,dc=foo,dc=bar';
        $group = 'cn=team,ou=people,dc=foo,dc=bar';

        $this->writeToProvider(static function (LdapClient $provider) use ($member, $group): void {
            $provider->create(Entry::fromArray(
                $member,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'teammate',
                    'sn' => 'Mate',
                ],
            ));
            $provider->create(Entry::fromArray(
                $group,
                [
                    'objectClass' => 'groupOfNames',
                    'cn' => 'team',
                    'member' => $member,
                ],
            ));
        });
        self::assertNotNull($this->waitForReplica($group));

        $this->writeToProvider(static function (LdapClient $provider) use ($member): void {
            $provider->rename(
                $member,
                'cn=renamedmate',
            );
        });
        self::assertNotNull($this->waitForReplica($renamed));

        self::assertSame(
            [$renamed],
            array_values($this->tryReadFromReplica($group, ['member'])?->get('member')?->getValues() ?? []),
        );
    }

    public function test_a_group_keeps_a_member_renamed_away_while_a_new_entry_takes_its_dn(): void
    {
        $member = 'cn=claimed,ou=people,dc=foo,dc=bar';
        $renamed = 'cn=claimedaway,ou=people,dc=foo,dc=bar';
        $group = 'cn=claimteam,ou=people,dc=foo,dc=bar';

        $this->writeToProvider(static function (LdapClient $provider) use ($member, $group): void {
            $provider->create(Entry::fromArray(
                $member,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'claimed',
                    'sn' => 'Original',
                ],
            ));
            $provider->create(Entry::fromArray(
                $group,
                [
                    'objectClass' => 'groupOfNames',
                    'cn' => 'claimteam',
                    'member' => $member,
                ],
            ));
        });
        self::assertNotNull($this->waitForReplica($group));
        $memberUuid = $this->providerUuidOf($member);

        $this->writeToProvider(static function (LdapClient $provider) use ($member, $renamed): void {
            $provider->rename(
                $member,
                'cn=claimedaway',
            );
            $provider->create(Entry::fromArray(
                $member,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'claimed',
                    'sn' => 'Newcomer',
                ],
            ));
            $provider->sendAndReceive(Operations::modify(
                $renamed,
                Change::replace(
                    'sn',
                    'Moved',
                ),
            ));
        });
        $newcomerUuid = $this->providerUuidOf($member);

        self::assertSame(
            $memberUuid,
            $this->waitForReplicaUuid(
                $renamed,
                $memberUuid,
            ),
        );
        self::assertSame(
            $newcomerUuid,
            $this->waitForReplicaUuid(
                $member,
                $newcomerUuid,
            ),
        );
        self::assertSame(
            [$renamed],
            array_values($this->tryReadFromReplica($group, ['member'])?->get('member')?->getValues() ?? []),
        );
    }

    public function test_a_full_refresh_links_a_group_to_the_entry_created_again_at_its_members_dn(): void
    {
        $member = 'cn=recreated,ou=people,dc=foo,dc=bar';
        $group = 'cn=reteam,ou=people,dc=foo,dc=bar';

        $this->writeToProvider(static function (LdapClient $provider) use ($member, $group): void {
            $provider->create(Entry::fromArray(
                $member,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'recreated',
                    'sn' => 'Original',
                ],
            ));
            $provider->create(Entry::fromArray(
                $group,
                [
                    'objectClass' => 'groupOfNames',
                    'cn' => 'reteam',
                    'member' => $member,
                ],
            ));
        });
        self::assertSame(
            [$member],
            $this->waitForReplicaValues(
                $group,
                'member',
                [$member],
            ),
        );

        $this->restartAfterProviderChanges(self::RECREATED_MEMBER_CHANGES);
        $uuid = $this->providerUuidOf($member);

        self::assertSame(
            $uuid,
            $this->waitForReplicaUuid(
                $member,
                $uuid,
            ),
        );
        self::assertSame(
            [$member],
            $this->waitForReplicaValues(
                $group,
                'member',
                [$member],
            ),
        );
    }

    public function test_a_group_keeps_a_unique_member_and_its_uid_the_provider_renames(): void
    {
        $member = 'cn=uniquemate,ou=people,dc=foo,dc=bar';
        $renamed = 'cn=renameduniquemate,ou=people,dc=foo,dc=bar';
        $group = 'cn=uniqueteam,ou=people,dc=foo,dc=bar';

        $this->writeToProvider(static function (LdapClient $provider) use ($member, $group): void {
            $provider->create(Entry::fromArray(
                $member,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'uniquemate',
                    'sn' => 'Mate',
                ],
            ));
            $provider->create(Entry::fromArray(
                $group,
                [
                    'objectClass' => 'groupOfUniqueNames',
                    'cn' => 'uniqueteam',
                    'uniqueMember' => $member . "#'0101'B",
                ],
            ));
        });
        self::assertNotNull($this->waitForReplica($group));

        $this->writeToProvider(static function (LdapClient $provider) use ($member): void {
            $provider->rename(
                $member,
                'cn=renameduniquemate',
            );
        });
        self::assertNotNull($this->waitForReplica($renamed));

        self::assertSame(
            [$renamed . "#'0101'B"],
            array_values($this->tryReadFromReplica(
                $group,
                ['uniqueMember'],
            )?->get('uniqueMember')?->getValues() ?? []),
        );
    }

    public function test_a_full_refresh_links_a_unique_member_and_its_uid_to_the_entry_created_again_at_its_dn(): void
    {
        $member = 'cn=recreatedunique,ou=people,dc=foo,dc=bar';
        $group = 'cn=reuniqueteam,ou=people,dc=foo,dc=bar';

        $this->writeToProvider(static function (LdapClient $provider) use ($member, $group): void {
            $provider->create(Entry::fromArray(
                $member,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'recreatedunique',
                    'sn' => 'Original',
                ],
            ));
            $provider->create(Entry::fromArray(
                $group,
                [
                    'objectClass' => 'groupOfUniqueNames',
                    'cn' => 'reuniqueteam',
                    'uniqueMember' => $member . "#'0101'B",
                ],
            ));
        });
        self::assertSame(
            [$member . "#'0101'B"],
            $this->waitForReplicaValues(
                $group,
                'uniqueMember',
                [$member . "#'0101'B"],
            ),
        );

        $this->restartAfterProviderChanges(self::RECREATED_UNIQUE_MEMBER_CHANGES);
        $uuid = $this->providerUuidOf($member);

        self::assertSame(
            $uuid,
            $this->waitForReplicaUuid(
                $member,
                $uuid,
            ),
        );
        self::assertSame(
            [$member . "#'0101'B"],
            $this->waitForReplicaValues(
                $group,
                'uniqueMember',
                [$member . "#'0101'B"],
            ),
        );
    }

    /**
     * @param list<string> $values
     *
     * @return list<string>
     */
    private function waitForReplicaValues(
        string $dn,
        string $attribute,
        array $values,
        float $timeoutSeconds = 15.0,
    ): array {
        $deadline = microtime(true) + $timeoutSeconds;

        do {
            $held = array_values($this->tryReadFromReplica(
                $dn,
                [$attribute],
            )?->get($attribute)?->getValues() ?? []);

            if ($held === $values) {
                return $held;
            }

            usleep(100_000);
        } while (microtime(true) < $deadline);

        return $held;
    }
}
