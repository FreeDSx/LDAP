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

namespace Tests\Integration\FreeDSx\Ldap\Storage\Concern\Write;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;
use Tests\Support\FreeDSx\Ldap\Seed\BackendSeedGrants;

use function microtime;
use function usleep;

/**
 * Renaming and moving an entry that has subordinates, which travel with it (RFC 4511 §4.9).
 */
trait SubtreeMoveTestsTrait
{
    public function testRenameMovesTheSubordinatesOfTheEntry(): void
    {
        $this->seedSubtreeToMove();

        $this->asAdmin(fn(LdapClient $admin) => $admin->rename('ou=dept,dc=foo,dc=bar', 'ou=division', true));

        self::assertSame(
            [
                'cn=deep,cn=lead,ou=division,dc=foo,dc=bar',
                'cn=lead,ou=division,dc=foo,dc=bar',
                'ou=division,dc=foo,dc=bar',
            ],
            $this->entryDNsUnder('ou=division,dc=foo,dc=bar'),
        );

        $this->deleteSubtree('ou=division,dc=foo,dc=bar');
    }

    public function testRenamingASubtreeWithMultibyteDNsRekeysEveryDescendant(): void
    {
        $this->asAdmin(function (LdapClient $admin): void {
            $admin->create(Entry::fromArray('ou=café,dc=foo,dc=bar', ['ou' => 'café', 'objectClass' => 'organizationalUnit']));
            $admin->create(Entry::fromArray('ou=münchen,ou=café,dc=foo,dc=bar', ['ou' => 'münchen', 'objectClass' => 'organizationalUnit']));
            $admin->create(Entry::fromArray(
                'cn=josé,ou=münchen,ou=café,dc=foo,dc=bar',
                ['cn' => 'josé', 'sn' => 'Ortiz', 'objectClass' => 'inetOrgPerson'],
            ));

            $admin->rename('ou=café,dc=foo,dc=bar', 'ou=zürich', true);
        });

        self::assertSame(
            [
                'cn=josé,ou=münchen,ou=zürich,dc=foo,dc=bar',
                'ou=münchen,ou=zürich,dc=foo,dc=bar',
                'ou=zürich,dc=foo,dc=bar',
            ],
            $this->entryDNsUnder('ou=zürich,dc=foo,dc=bar'),
        );

        $this->deleteSubtree('ou=zürich,dc=foo,dc=bar');
    }

    public function testRenameLeavesNothingBehindAtTheOldSubtree(): void
    {
        $this->seedSubtreeToMove();

        $this->asAdmin(fn(LdapClient $admin) => $admin->rename('ou=dept,dc=foo,dc=bar', 'ou=division', true));

        self::assertCount(
            0,
            $this->ldapClient()->search(
                Operations::search(Filters::equal('ou', 'dept'))
                    ->base('dc=foo,dc=bar')
                    ->useSubtreeScope(),
            ),
        );

        $this->deleteSubtree('ou=division,dc=foo,dc=bar');
    }

    public function testMoveRelocatesTheEntryAndItsSubordinatesUnderANewSuperior(): void
    {
        $this->seedSubtreeToMove();

        $this->asAdmin(fn(LdapClient $admin) => $admin->move('ou=dept,dc=foo,dc=bar', 'ou=people,dc=foo,dc=bar'));

        self::assertSame(
            [
                'cn=deep,cn=lead,ou=dept,ou=people,dc=foo,dc=bar',
                'cn=lead,ou=dept,ou=people,dc=foo,dc=bar',
                'ou=dept,ou=people,dc=foo,dc=bar',
            ],
            $this->entryDNsUnder('ou=dept,ou=people,dc=foo,dc=bar'),
        );

        $this->deleteSubtree('ou=dept,ou=people,dc=foo,dc=bar');
    }

    public function testMovedSubordinatesAreStillFoundByAnIndexedFilter(): void
    {
        $this->seedSubtreeToMove();

        $this->asAdmin(fn(LdapClient $admin) => $admin->rename('ou=dept,dc=foo,dc=bar', 'ou=division', true));

        $found = $this->ldapClient()->search(
            Operations::search(Filters::equal('cn', 'deep'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );
        self::assertSame(
            'cn=deep,cn=lead,ou=division,dc=foo,dc=bar',
            $found->first()?->getDn()->toString(),
        );

        $this->deleteSubtree('ou=division,dc=foo,dc=bar');
    }

    public function testMoveIntoItsOwnSubtreeIsRefused(): void
    {
        $this->seedSubtreeToMove();
        $this->authenticateAdmin();

        try {
            $this->ldapClient()->move('ou=dept,dc=foo,dc=bar', 'cn=lead,ou=dept,dc=foo,dc=bar');
            self::fail('Moving an entry beneath itself should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::UNWILLING_TO_PERFORM,
                $e->getCode(),
            );
        }

        $this->deleteSubtree('ou=dept,dc=foo,dc=bar');
    }

    public function testRenamingASubtreeIsRefusedForANormalUser(): void
    {
        $this->seedSubtreeToMove();

        $this->authenticateUser();

        try {
            $this->ldapClient()->rename('ou=dept,dc=foo,dc=bar', 'ou=division', true);
            self::fail('A subtree rename should not be permitted under the default ACL.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                $e->getCode(),
            );
        }

        self::assertSame(
            [
                'cn=deep,cn=lead,ou=dept,dc=foo,dc=bar',
                'cn=lead,ou=dept,dc=foo,dc=bar',
                'ou=dept,dc=foo,dc=bar',
            ],
            $this->entryDNsUnder('ou=dept,dc=foo,dc=bar'),
        );

        $this->deleteSubtree('ou=dept,dc=foo,dc=bar');
    }

    public function testAnIdentityGrantedModifyDnCanRenameASubtree(): void
    {
        $this->seedMover();
        $this->seedSubtreeToMove();

        $this->authenticateMover();
        $this->ldapClient()->rename('ou=dept,dc=foo,dc=bar', 'ou=division', true);

        self::assertSame(
            [
                'cn=deep,cn=lead,ou=division,dc=foo,dc=bar',
                'cn=lead,ou=division,dc=foo,dc=bar',
                'ou=division,dc=foo,dc=bar',
            ],
            $this->entryDNsUnder('ou=division,dc=foo,dc=bar'),
        );

        $this->deleteSubtree('ou=division,dc=foo,dc=bar');
        $this->removeMover();
    }

    public function testRenamingInPlaceIsAllowedInsideAPinnedContainer(): void
    {
        $this->seedMover();
        $this->seedPinnedContainer();

        $this->authenticateMover();
        $this->ldapClient()->rename('cn=held,ou=pinned,dc=foo,dc=bar', 'cn=renamed', true);

        self::assertSame(
            [
                'cn=renamed,ou=pinned,dc=foo,dc=bar',
                'ou=pinned,dc=foo,dc=bar',
            ],
            $this->entryDNsUnder(BackendSeedGrants::PINNED_CONTAINER_DN),
        );

        $this->cleanUpRelocationFixtures();
    }

    public function testMovingOutOfAPinnedContainerIsRefused(): void
    {
        $this->seedMover();
        $this->seedPinnedContainer();

        $this->authenticateMover();

        try {
            $this->ldapClient()->move('cn=held,ou=pinned,dc=foo,dc=bar', 'dc=foo,dc=bar');
            self::fail('Moving out of a pinned container should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                $e->getCode(),
            );
        }

        $this->authenticateUser();
        self::assertNotNull($this->ldapClient()->read('cn=held,ou=pinned,dc=foo,dc=bar'));

        $this->cleanUpRelocationFixtures();
    }

    public function testMovingThePinnedContainerItselfIsRefused(): void
    {
        $this->seedMover();
        $this->seedPinnedContainer();
        $this->asAdmin(fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            'ou=elsewhere,dc=foo,dc=bar',
            ['ou' => 'elsewhere', 'objectClass' => 'organizationalUnit'],
        )));

        $this->authenticateMover();

        try {
            $this->ldapClient()->move(
                BackendSeedGrants::PINNED_CONTAINER_DN,
                'ou=elsewhere,dc=foo,dc=bar',
            );
            self::fail('Moving the pinned container itself should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                $e->getCode(),
            );
        }

        $this->authenticateUser();
        self::assertNotNull($this->ldapClient()->read('cn=held,ou=pinned,dc=foo,dc=bar'));

        $this->asAdmin(fn(LdapClient $admin) => $admin->delete('ou=elsewhere,dc=foo,dc=bar'));
        $this->cleanUpRelocationFixtures();
    }

    public function testMovingAnUnguardedContainerIsAllowed(): void
    {
        $this->seedMover();
        $this->asAdmin(function (LdapClient $admin): void {
            $admin->create(Entry::fromArray(
                'ou=loosecontainer,dc=foo,dc=bar',
                ['ou' => 'loosecontainer', 'objectClass' => 'organizationalUnit'],
            ));
            $admin->create(Entry::fromArray(
                'ou=elsewhere,dc=foo,dc=bar',
                ['ou' => 'elsewhere', 'objectClass' => 'organizationalUnit'],
            ));
        });

        $this->authenticateMover();
        $this->moveOnceGranted(
            'ou=loosecontainer,dc=foo,dc=bar',
            'ou=elsewhere,dc=foo,dc=bar',
        );

        $this->authenticateUser();
        self::assertNotNull($this->ldapClient()->read('ou=loosecontainer,ou=elsewhere,dc=foo,dc=bar'));

        $this->asAdmin(function (LdapClient $admin): void {
            $admin->delete('ou=loosecontainer,ou=elsewhere,dc=foo,dc=bar');
            $admin->delete('ou=elsewhere,dc=foo,dc=bar');
        });
        $this->removeMover();
    }

    public function testMovingIntoASealedContainerIsRefused(): void
    {
        $this->seedMover();
        $this->seedPinnedContainer();
        $this->asAdmin(function (LdapClient $admin): void {
            $admin->create(Entry::fromArray(
                BackendSeedGrants::SEALED_CONTAINER_DN,
                ['ou' => 'sealed', 'objectClass' => 'organizationalUnit'],
            ));
            $admin->create(Entry::fromArray(
                'cn=loose,dc=foo,dc=bar',
                ['cn' => 'loose', 'sn' => 'Loose', 'objectClass' => 'inetOrgPerson'],
            ));
        });

        $this->authenticateMover();

        try {
            $this->ldapClient()->move(
                'cn=loose,dc=foo,dc=bar',
                BackendSeedGrants::SEALED_CONTAINER_DN,
            );
            self::fail('Moving into a sealed container should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                $e->getCode(),
            );
        }

        $this->authenticateUser();
        self::assertNotNull($this->ldapClient()->read('cn=loose,dc=foo,dc=bar'));

        $this->asAdmin(function (LdapClient $admin): void {
            $admin->delete('cn=loose,dc=foo,dc=bar');
            $admin->delete(BackendSeedGrants::SEALED_CONTAINER_DN);
        });
        $this->cleanUpRelocationFixtures();
    }

    /**
     * Created per test rather than seeded, so the shared fixture's entry counts stay as every other case expects.
     */
    private function seedMover(): void
    {
        $this->asAdmin(function (LdapClient $admin): void {
            $admin->create(Entry::fromArray(
                BackendSeedGrants::MOVER_DN,
                [
                    'cn' => 'mover',
                    'sn' => 'Mover',
                    'userPassword' => BackendSeedGrants::MOVER_PASSWORD,
                    'objectClass' => 'inetOrgPerson',
                ],
            ));
            $admin->create(Entry::fromArray(
                BackendSeedGrants::MOVERS_GROUP_DN,
                [
                    'cn' => 'movers',
                    'member' => BackendSeedGrants::MOVER_DN,
                    'objectClass' => 'groupOfNames',
                ],
            ));
        });
    }

    private function removeMover(): void
    {
        $this->asAdmin(function (LdapClient $admin): void {
            $admin->delete(BackendSeedGrants::MOVERS_GROUP_DN);
            $admin->delete(BackendSeedGrants::MOVER_DN);
        });
    }

    private function authenticateMover(): void
    {
        $this->ldapClient()->bind(
            BackendSeedGrants::MOVER_DN,
            BackendSeedGrants::MOVER_PASSWORD,
        );
    }

    private function moveOnceGranted(
        string $dn,
        string $newParent,
    ): void {
        // The server may remember for a few seconds that the group did not exist.
        $deadline = microtime(true) + 15.0;

        while (true) {
            try {
                $this->ldapClient()->move(
                    $dn,
                    $newParent,
                );

                return;
            } catch (OperationException $e) {
                if ($e->getCode() !== ResultCode::INSUFFICIENT_ACCESS_RIGHTS || microtime(true) >= $deadline) {
                    throw $e;
                }
            }

            usleep(200_000);
        }
    }

    /**
     * The container cn=mover is denied moving entries out of, holding one entry to try it with.
     */
    private function seedPinnedContainer(): void
    {
        $this->asAdmin(function (LdapClient $admin): void {
            $admin->create(Entry::fromArray(
                BackendSeedGrants::PINNED_CONTAINER_DN,
                ['ou' => 'pinned', 'objectClass' => 'organizationalUnit'],
            ));
            $admin->create(Entry::fromArray(
                'cn=held,ou=pinned,dc=foo,dc=bar',
                ['cn' => 'held', 'sn' => 'Held', 'objectClass' => 'inetOrgPerson'],
            ));
        });
    }

    private function cleanUpRelocationFixtures(): void
    {
        $this->deleteSubtree(BackendSeedGrants::PINNED_CONTAINER_DN);
        $this->removeMover();
    }

    /**
     * A three-level subtree, so a rename has to reach past the entries directly beneath the base.
     */
    private function seedSubtreeToMove(): void
    {
        $this->asAdmin(function (LdapClient $admin): void {
            $admin->create(Entry::fromArray(
                'ou=dept,dc=foo,dc=bar',
                ['ou' => 'dept', 'objectClass' => 'organizationalUnit'],
            ));
            $admin->create(Entry::fromArray(
                'cn=lead,ou=dept,dc=foo,dc=bar',
                ['cn' => 'lead', 'sn' => 'Lead', 'objectClass' => 'inetOrgPerson'],
            ));
            $admin->create(Entry::fromArray(
                'cn=deep,cn=lead,ou=dept,dc=foo,dc=bar',
                ['cn' => 'deep', 'sn' => 'Deep', 'objectClass' => 'inetOrgPerson'],
            ));
        });
    }

    /**
     * @return list<string>
     */
    private function entryDNsUnder(string $baseDn): array
    {
        $entryDNs = [];

        foreach ($this->ldapClient()->search(
            Operations::search(Filters::present('objectClass'))
                ->base($baseDn)
                ->useSubtreeScope(),
        ) as $entry) {
            $entryDNs[] = $entry->getDn()->toString();
        }
        sort($entryDNs);

        return $entryDNs;
    }

    /**
     * Deepest first, since an entry holding subordinates cannot be deleted.
     */
    private function deleteSubtree(string $baseDn): void
    {
        $this->asAdmin(function (LdapClient $admin) use ($baseDn): void {
            $entryDNs = $this->entryDNsUnder($baseDn);
            usort(
                $entryDNs,
                static fn(string $a, string $b): int => substr_count($b, ',') <=> substr_count($a, ','),
            );

            foreach ($entryDNs as $dn) {
                $admin->delete($dn);
            }
        });
    }
}
