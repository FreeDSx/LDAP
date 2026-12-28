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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;
use Tests\Support\FreeDSx\Ldap\LdapReplicaCommand;

/**
 * Entries the provider adds, deletes and moves reaching the replica.
 */
trait ReplicaPropagationTestsTrait
{
    public function test_seeded_entries_replicate_to_the_replica(): void
    {
        self::assertNotNull($this->waitForReplica('cn=alice,ou=people,dc=foo,dc=bar'));
    }

    public function test_the_monitor_reports_a_replica_in_step_with_its_provider(): void
    {
        $monitor = $this->waitForReplicaMonitor(
            static fn(Entry $monitor): bool => $monitor->get('replicaState')?->firstValue() === 'persisting'
                && $monitor->get('sharedSyncState')?->firstValue() === 'persisting',
        );

        self::assertSame(
            [
                '0',
                '0',
                true,
                true,
            ],
            [
                $monitor->get('replicaConsecutiveFailures')?->firstValue(),
                $monitor->get('sharedSyncConsecutiveFailures')?->firstValue(),
                $monitor->has('replicaLastSuccessTime'),
                $monitor->has('sharedSyncLastSuccessTime'),
            ],
        );
    }

    /**
     * Full refresh must ship both populations, or it would disagree with the incremental path.
     */
    public function test_seeded_subentries_replicate_to_the_replica(): void
    {
        self::assertNotNull($this->waitForReplica('cn=sync-policy,ou=people,dc=foo,dc=bar'));
    }

    public function test_an_add_on_the_provider_propagates_to_the_replica(): void
    {
        $this->writeToProvider(static function (LdapClient $provider): void {
            $provider->create(Entry::fromArray(
                'cn=dave,ou=people,dc=foo,dc=bar',
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'dave',
                    'sn' => 'Davis',
                ],
            ));
        });

        self::assertNotNull($this->waitForReplica('cn=dave,ou=people,dc=foo,dc=bar'));
    }

    public function test_a_delete_on_the_provider_propagates_to_the_replica(): void
    {
        $this->writeToProvider(static function (LdapClient $provider): void {
            $provider->create(Entry::fromArray(
                'cn=eve,ou=people,dc=foo,dc=bar',
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'eve',
                    'sn' => 'Evans',
                ],
            ));
        });
        self::assertNotNull($this->waitForReplica('cn=eve,ou=people,dc=foo,dc=bar'));

        $this->writeToProvider(static function (LdapClient $provider): void {
            $provider->delete('cn=eve,ou=people,dc=foo,dc=bar');
        });
        self::assertNull($this->waitForReplicaGone('cn=eve,ou=people,dc=foo,dc=bar'));
    }

    /**
     * Coalesced deletes name only UUIDs, so the replica has to resolve each one rather than read a DN off the message.
     */
    public function test_multiple_deletes_on_the_provider_propagate_as_a_uuid_set(): void
    {
        $entryDNs = [
            'cn=ivan,ou=people,dc=foo,dc=bar',
            'cn=judy,ou=people,dc=foo,dc=bar',
            'cn=karl,ou=people,dc=foo,dc=bar',
        ];

        $this->writeToProvider(static function (LdapClient $provider) use ($entryDNs): void {
            foreach ($entryDNs as $dn) {
                $provider->create(Entry::fromArray(
                    $dn,
                    [
                        'objectClass' => 'inetOrgPerson',
                        'cn' => explode('=', explode(',', $dn)[0])[1],
                        'sn' => 'Doomed',
                    ],
                ));
            }
        });

        foreach ($entryDNs as $dn) {
            self::assertNotNull($this->waitForReplica($dn));
        }

        $this->writeToProvider(static function (LdapClient $provider) use ($entryDNs): void {
            foreach ($entryDNs as $dn) {
                $provider->delete($dn);
            }
        });

        foreach ($entryDNs as $dn) {
            self::assertNull(
                $this->waitForReplicaGone($dn),
                'Every entry named by the delete set must be removed from the replica.',
            );
        }
    }

    /**
     * RFC 4533 §3.6 keys entries by entryUUID, so a move must relocate the replica's copy rather than add a second.
     */
    public function test_a_rename_on_the_provider_relocates_rather_than_duplicating(): void
    {
        $this->writeToProvider(static function (LdapClient $provider): void {
            $provider->create(Entry::fromArray(
                'cn=frank,ou=people,dc=foo,dc=bar',
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'frank',
                    'sn' => 'Franklin',
                ],
            ));
        });
        self::assertNotNull($this->waitForReplica('cn=frank,ou=people,dc=foo,dc=bar'));

        $this->writeToProvider(static function (LdapClient $provider): void {
            $provider->rename(
                'cn=frank,ou=people,dc=foo,dc=bar',
                'cn=franklin',
            );
        });

        self::assertNotNull($this->waitForReplica('cn=franklin,ou=people,dc=foo,dc=bar'));
        self::assertNull(
            $this->waitForReplicaGone('cn=frank,ou=people,dc=foo,dc=bar'),
            'The replica must not keep the entry at the DN it moved from.',
        );
    }

    /**
     * A subtree move journals one record per relocated entry, so every descendant has to relocate too.
     */
    public function test_a_subtree_move_on_the_provider_relocates_every_descendant(): void
    {
        $this->writeToProvider(static function (LdapClient $provider): void {
            $provider->create(Entry::fromArray(
                'ou=staff,dc=foo,dc=bar',
                [
                    'objectClass' => 'organizationalUnit',
                    'ou' => 'staff',
                ],
            ));
            $provider->create(Entry::fromArray(
                'cn=grace,ou=staff,dc=foo,dc=bar',
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'grace',
                    'sn' => 'Hopper',
                ],
            ));
        });
        self::assertNotNull($this->waitForReplica('cn=grace,ou=staff,dc=foo,dc=bar'));

        $this->writeToProvider(static function (LdapClient $provider): void {
            $provider->rename(
                'ou=staff,dc=foo,dc=bar',
                'ou=crew',
            );
        });

        self::assertNotNull($this->waitForReplica('cn=grace,ou=crew,dc=foo,dc=bar'));
        self::assertNull(
            $this->waitForReplicaGone('cn=grace,ou=staff,dc=foo,dc=bar'),
            'A descendant must not be left behind beneath the old base.',
        );
        self::assertNull(
            $this->waitForReplicaGone('ou=staff,dc=foo,dc=bar'),
            'The moved base must not be left behind either.',
        );
    }

    public function test_an_entry_moved_where_the_sync_identity_cannot_read_leaves_the_replica(): void
    {
        $this->writeToProvider(static function (LdapClient $provider): void {
            $provider->create(Entry::fromArray(
                LdapReplicaCommand::HIDDEN_FROM_SYNC,
                [
                    'objectClass' => 'organizationalUnit',
                    'ou' => 'hidden',
                ],
            ));
            $provider->create(Entry::fromArray(
                'cn=ivy,ou=people,dc=foo,dc=bar',
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'ivy',
                    'sn' => 'Ivy',
                    'userPassword' => 'ivypass',
                ],
            ));
        });
        self::assertNotNull($this->waitForReplica('cn=ivy,ou=people,dc=foo,dc=bar'));
        $this->assertBind(
            'cn=ivy,ou=people,dc=foo,dc=bar',
            'ivypass',
            true,
        );

        $this->writeToProvider(static function (LdapClient $provider): void {
            $provider->move(
                'cn=ivy,ou=people,dc=foo,dc=bar',
                LdapReplicaCommand::HIDDEN_FROM_SYNC,
            );
        });

        self::assertNull($this->waitForReplicaGone('cn=ivy,ou=people,dc=foo,dc=bar'));
        $this->assertBind(
            'cn=ivy,ou=people,dc=foo,dc=bar',
            'ivypass',
            false,
        );
    }

    public function test_an_entry_the_provider_hides_from_anyone_still_reaches_the_replica(): void
    {
        $dn = 'cn=olive,' . LdapReplicaCommand::HIDDEN_FROM_ANYONE;
        $onProvider = [];

        $this->writeToProvider(static function (LdapClient $provider) use ($dn, &$onProvider): void {
            $provider->create(Entry::fromArray(
                LdapReplicaCommand::HIDDEN_FROM_ANYONE,
                [
                    'objectClass' => 'organizationalUnit',
                    'ou' => 'private',
                ],
            ));
            $provider->create(Entry::fromArray(
                $dn,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'olive',
                    'sn' => 'Olive',
                ],
            ));
            $onProvider = $provider->search(
                Operations::search(Filters::equal(
                    'cn',
                    'olive',
                ))->base('ou=people,dc=foo,dc=bar'),
            );
        });

        self::assertCount(
            0,
            $onProvider,
        );
        self::assertTrue($this->pollUntil(fn(): bool => $this->asManager(
            static fn(LdapClient $manager): bool => $manager->read($dn) !== null,
        )));
    }

    public function test_an_entry_deleted_and_readded_at_one_dn_in_one_window_replicates_as_the_new_entry(): void
    {
        $dn = 'cn=reused,ou=people,dc=foo,dc=bar';

        $this->writeToProvider(static function (LdapClient $provider) use ($dn): void {
            $provider->create(Entry::fromArray(
                $dn,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'reused',
                    'sn' => 'Original',
                    'userPassword' => 'oldpass',
                ],
            ));
        });
        self::assertNotNull($this->waitForReplica($dn));

        $this->writeToProvider(static function (LdapClient $provider) use ($dn): void {
            $provider->delete($dn);
            $provider->create(Entry::fromArray(
                $dn,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'reused',
                    'sn' => 'Recreated',
                    'userPassword' => 'newpass',
                ],
            ));
        });
        $uuid = $this->providerUuidOf($dn);

        self::assertSame(
            $uuid,
            $this->waitForReplicaUuid(
                $dn,
                $uuid,
            ),
        );
        $this->assertBind(
            $dn,
            'newpass',
            true,
        );
    }

    public function test_an_entry_renamed_onto_a_dn_deleted_in_the_same_window_replicates_at_that_dn(): void
    {
        $target = 'cn=vacated,ou=people,dc=foo,dc=bar';
        $mover = 'cn=arriving,ou=people,dc=foo,dc=bar';

        $this->writeToProvider(static function (LdapClient $provider) use ($target, $mover): void {
            foreach ([$target, $mover] as $dn) {
                $provider->create(Entry::fromArray(
                    $dn,
                    [
                        'objectClass' => 'inetOrgPerson',
                        'cn' => explode('=', explode(',', $dn)[0])[1],
                        'sn' => 'Shuffled',
                    ],
                ));
            }
        });
        self::assertNotNull($this->waitForReplica($target));
        self::assertNotNull($this->waitForReplica($mover));
        $moverUuid = $this->providerUuidOf($mover);

        $this->writeToProvider(static function (LdapClient $provider) use ($target, $mover): void {
            $provider->delete($target);
            $provider->rename(
                $mover,
                'cn=vacated',
            );
        });

        self::assertSame(
            $moverUuid,
            $this->waitForReplicaUuid(
                $target,
                $moverUuid,
            ),
        );
        self::assertNull($this->waitForReplicaGone($mover));
    }
}
