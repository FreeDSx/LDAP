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

namespace Tests\Support\FreeDSx\Ldap\Storage;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\DnTooLongException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\EntryAlreadyExistsException;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;

/**
 * Shared renameSubtree() contract, so every adapter moves a subtree the same way.
 *
 * @mixin \PHPUnit\Framework\TestCase
 */
trait SubtreeRenameStorageContractTests
{
    public function test_renaming_a_subtree_moves_the_base_entry(): void
    {
        $container = $this->renameContainer();
        $this->renamePeopleToStaff($container);

        self::assertNull($this->storedEntry($container, 'ou=people,dc=foo,dc=bar'));
        self::assertSame(
            'ou=Staff,dc=foo,dc=bar',
            $this->storedEntry($container, 'ou=staff,dc=foo,dc=bar')?->getDn()->toString(),
        );
    }

    public function test_renaming_a_subtree_moves_every_child(): void
    {
        $container = $this->renameContainer();
        $this->renamePeopleToStaff($container);

        self::assertSame(
            [
                'cn=Alice,ou=Staff,dc=foo,dc=bar',
                'cn=Bob,ou=Staff,dc=foo,dc=bar',
                'cn=dave,ou=staff,dc=foo,dc=bar',
            ],
            $this->storedDNsUnder(
                $container,
                'ou=staff,dc=foo,dc=bar',
            ),
        );
    }

    public function test_renaming_a_subtree_moves_a_descendant_nested_below_a_child(): void
    {
        $container = $this->renameContainer();
        $this->renamePeopleToStaff($container);

        self::assertSame(
            'cn=Laptop,cn=Alice,ou=Staff,dc=foo,dc=bar',
            $this->storedEntry($container, 'cn=laptop,cn=alice,ou=staff,dc=foo,dc=bar')?->getDn()->toString(),
        );
    }

    public function test_renaming_a_subtree_reparents_the_children_it_moves(): void
    {
        $container = $this->renameContainer();
        $this->renamePeopleToStaff($container);

        $reader = $container->get(ReadEntryInterface::class);

        self::assertTrue($reader->hasChildren(new Dn('ou=staff,dc=foo,dc=bar')));
        self::assertFalse($reader->hasChildren(new Dn('ou=people,dc=foo,dc=bar')));
    }

    public function test_renaming_a_subtree_leaves_entries_outside_it_alone(): void
    {
        $container = $this->renameContainer();
        $this->renamePeopleToStaff($container);

        self::assertSame(
            'cn=Carol,ou=Groups,dc=foo,dc=bar',
            $this->storedEntry($container, 'cn=carol,ou=groups,dc=foo,dc=bar')?->getDn()->toString(),
        );
    }

    public function test_renaming_a_subtree_keeps_the_attributes_of_a_moved_entry(): void
    {
        $container = $this->renameContainer();
        $this->renamePeopleToStaff($container);

        self::assertSame(
            ['Alice'],
            $this->storedEntry($container, 'cn=alice,ou=staff,dc=foo,dc=bar')?->get('cn')?->getValues(),
        );
    }

    public function test_renaming_a_subtree_canonicalizes_a_descendant_that_spells_the_source_differently(): void
    {
        $container = $this->renameContainer();
        $this->renamePeopleToStaff($container);

        self::assertSame(
            'cn=dave,ou=staff,dc=foo,dc=bar',
            $this->storedEntry($container, 'cn=dave,ou=staff,dc=foo,dc=bar')?->getDn()->toString(),
        );
    }

    public function test_renaming_a_subtree_slices_multibyte_DNs_on_character_boundaries(): void
    {
        $container = $this->makeStorageContainer(
            new Entry(new Dn('dc=foo,dc=bar')),
            new Entry(new Dn('ou=Москва,dc=foo,dc=bar')),
            new Entry(new Dn('cn=Zoë,ou=Москва,dc=foo,dc=bar')),
        );

        $container->get(WriteEntryInterface::class)->renameSubtree(
            new Dn('ou=москва,dc=foo,dc=bar'),
            new Dn('ou=Ω,dc=foo,dc=bar'),
        );

        self::assertSame(
            'cn=Zoë,ou=Ω,dc=foo,dc=bar',
            $this->storedEntry($container, 'cn=zoë,ou=ω,dc=foo,dc=bar')?->getDn()->toString(),
        );
    }

    public function test_renaming_a_subtree_that_does_not_exist_changes_nothing(): void
    {
        $container = $this->renameContainer();

        $container->get(WriteEntryInterface::class)->renameSubtree(
            new Dn('ou=missing,dc=foo,dc=bar'),
            new Dn('ou=Staff,dc=foo,dc=bar'),
        );

        self::assertNull($this->storedEntry($container, 'ou=staff,dc=foo,dc=bar'));
        self::assertNotNull($this->storedEntry($container, 'cn=alice,ou=people,dc=foo,dc=bar'));
    }

    public function test_renaming_a_subtree_into_its_own_subtree_is_refused(): void
    {
        $container = $this->renameContainer();

        $this->expectException(InvalidArgumentException::class);

        $container->get(WriteEntryInterface::class)->renameSubtree(
            new Dn('ou=people,dc=foo,dc=bar'),
            new Dn('ou=Staff,ou=people,dc=foo,dc=bar'),
        );
    }

    public function test_renaming_a_subtree_onto_an_occupied_dn_is_refused_and_moves_nothing(): void
    {
        $container = $this->renameContainer();

        try {
            $container->get(WriteEntryInterface::class)->renameSubtree(
                new Dn('ou=people,dc=foo,dc=bar'),
                new Dn('ou=Groups,dc=foo,dc=bar'),
            );
            self::fail('Renaming onto an occupied DN should have been refused.');
        } catch (EntryAlreadyExistsException $e) {
            self::assertSame(
                ResultCode::ENTRY_ALREADY_EXISTS,
                $e->getCode(),
            );
        }

        self::assertNotNull($this->storedEntry($container, 'cn=alice,ou=people,dc=foo,dc=bar'));
        self::assertNotNull($this->storedEntry($container, 'cn=carol,ou=groups,dc=foo,dc=bar'));
    }

    public function test_renaming_a_subtree_onto_one_holding_the_same_child_is_refused_and_moves_nothing(): void
    {
        $container = $this->makeStorageContainer(
            new Entry(new Dn('dc=foo,dc=bar')),
            new Entry(new Dn('ou=src,dc=foo,dc=bar')),
            new Entry(new Dn('cn=x,ou=src,dc=foo,dc=bar')),
            new Entry(new Dn('ou=dest,dc=foo,dc=bar')),
            new Entry(new Dn('cn=x,ou=dest,dc=foo,dc=bar')),
        );

        try {
            $container->get(WriteEntryInterface::class)->renameSubtree(
                new Dn('ou=src,dc=foo,dc=bar'),
                new Dn('ou=dest,dc=foo,dc=bar'),
            );
            self::fail('Renaming onto a subtree holding the same child should have been refused.');
        } catch (EntryAlreadyExistsException $e) {
            self::assertSame(
                [ResultCode::ENTRY_ALREADY_EXISTS, 'Entry already exists: ou=dest,dc=foo,dc=bar'],
                [$e->getCode(), $e->getMessage()],
            );
        }

        self::assertNotNull($this->storedEntry(
            $container,
            'cn=x,ou=src,dc=foo,dc=bar',
        ));
        self::assertNotNull($this->storedEntry(
            $container,
            'cn=x,ou=dest,dc=foo,dc=bar',
        ));
    }

    public function test_renaming_a_subtree_whose_child_lands_on_an_entry_without_a_parent_is_refused_and_moves_nothing(): void
    {
        $container = $this->makeStorageContainer(
            new Entry(new Dn('dc=foo,dc=bar')),
            new Entry(new Dn('ou=src,dc=foo,dc=bar')),
            new Entry(new Dn('cn=x,ou=src,dc=foo,dc=bar')),
            new Entry(new Dn('cn=x,ou=dest,dc=foo,dc=bar')),
        );

        $this->assertRenameToDestIsRefused($container);

        self::assertSame(
            [
                'ou=src,dc=foo,dc=bar' => true,
                'cn=x,ou=src,dc=foo,dc=bar' => true,
                'cn=x,ou=dest,dc=foo,dc=bar' => true,
            ],
            $this->presence(
                $container,
                'ou=src,dc=foo,dc=bar',
                'cn=x,ou=src,dc=foo,dc=bar',
                'cn=x,ou=dest,dc=foo,dc=bar',
            ),
        );
    }

    public function test_renaming_a_subtree_whose_grandchild_lands_on_an_entry_without_a_parent_is_refused_and_moves_nothing(): void
    {
        $container = $this->makeStorageContainer(
            new Entry(new Dn('dc=foo,dc=bar')),
            new Entry(new Dn('ou=src,dc=foo,dc=bar')),
            new Entry(new Dn('cn=x,ou=src,dc=foo,dc=bar')),
            new Entry(new Dn('cn=y,cn=x,ou=src,dc=foo,dc=bar')),
            new Entry(new Dn('cn=y,cn=x,ou=dest,dc=foo,dc=bar')),
        );

        $this->assertRenameToDestIsRefused($container);

        self::assertSame(
            [
                'cn=x,ou=src,dc=foo,dc=bar' => true,
                'cn=y,cn=x,ou=src,dc=foo,dc=bar' => true,
                'cn=x,ou=dest,dc=foo,dc=bar' => false,
                'cn=y,cn=x,ou=dest,dc=foo,dc=bar' => true,
            ],
            $this->presence(
                $container,
                'cn=x,ou=src,dc=foo,dc=bar',
                'cn=y,cn=x,ou=src,dc=foo,dc=bar',
                'cn=x,ou=dest,dc=foo,dc=bar',
                'cn=y,cn=x,ou=dest,dc=foo,dc=bar',
            ),
        );
    }

    public function test_renaming_a_subtree_keeps_an_entry_without_a_parent_that_would_land_on_a_taken_dn(): void
    {
        $container = $this->makeStorageContainer(
            new Entry(new Dn('dc=foo,dc=bar')),
            new Entry(new Dn('ou=src,dc=foo,dc=bar')),
            new Entry(new Dn('cn=x,ou=gone,ou=src,dc=foo,dc=bar')),
            new Entry(new Dn('cn=x,ou=gone,ou=dest,dc=foo,dc=bar')),
        );

        try {
            $container->get(WriteEntryInterface::class)->renameSubtree(
                new Dn('ou=src,dc=foo,dc=bar'),
                new Dn('ou=dest,dc=foo,dc=bar'),
            );
        } catch (EntryAlreadyExistsException) {
        }

        self::assertSame(
            [
                'cn=x,ou=gone,ou=src,dc=foo,dc=bar' => true,
                'cn=x,ou=gone,ou=dest,dc=foo,dc=bar' => true,
            ],
            $this->presence(
                $container,
                'cn=x,ou=gone,ou=src,dc=foo,dc=bar',
                'cn=x,ou=gone,ou=dest,dc=foo,dc=bar',
            ),
        );
    }

    public function test_renaming_a_subtree_with_an_oversized_descendant_is_refused_and_moves_nothing(): void
    {
        $half = str_repeat(
            'é',
            2500,
        );
        $childDn = "cn={$half},ou=src,dc=foo,dc=bar";
        $longParentDn = "ou={$half},dc=foo,dc=bar";
        $movedBaseDn = "ou=src,{$longParentDn}";
        $container = $this->makeStorageContainer(
            new Entry(new Dn('dc=foo,dc=bar')),
            new Entry(new Dn('ou=src,dc=foo,dc=bar')),
            new Entry(new Dn($childDn)),
            new Entry(new Dn($longParentDn)),
        );

        try {
            $container->get(WriteEntryInterface::class)->renameSubtree(
                new Dn('ou=src,dc=foo,dc=bar'),
                new Dn($movedBaseDn),
            );
            self::fail('Renaming a subtree with a descendant past the DN byte limit should have been refused.');
        } catch (DnTooLongException $e) {
            self::assertSame(
                ResultCode::ADMIN_LIMIT_EXCEEDED,
                $e->getCode(),
            );
        }

        self::assertSame(
            [
                'ou=src,dc=foo,dc=bar' => true,
                $childDn => true,
                $movedBaseDn => false,
            ],
            $this->presence(
                $container,
                'ou=src,dc=foo,dc=bar',
                $childDn,
                $movedBaseDn,
            ),
        );
    }

    /**
     * @param Entry ...$entries Seeded, each given an entryUUID, before the contract runs.
     * @return Container the graph holding the seeded entries, which every storage contract resolves from
     */
    abstract protected function makeStorageContainer(Entry ...$entries): Container;

    private function renameContainer(): Container
    {
        return $this->makeStorageContainer(
            new Entry(new Dn('dc=foo,dc=bar')),
            new Entry(new Dn('ou=People,dc=foo,dc=bar')),
            new Entry(new Dn('ou=Groups,dc=foo,dc=bar')),
            new Entry(
                new Dn('cn=Alice,ou=People,dc=foo,dc=bar'),
                new Attribute('cn', 'Alice'),
            ),
            new Entry(new Dn('cn=Bob,ou=People,dc=foo,dc=bar')),
            new Entry(new Dn('cn=Laptop,cn=Alice,ou=People,dc=foo,dc=bar')),
            // Stored with a spelling of the parent that the base entry does not carry.
            new Entry(new Dn('cn=dave,OU=people,dc=foo,dc=bar')),
            new Entry(new Dn('cn=Carol,ou=Groups,dc=foo,dc=bar')),
        );
    }

    private function renamePeopleToStaff(Container $container): void
    {
        $container->get(WriteEntryInterface::class)->renameSubtree(
            new Dn('ou=people,dc=foo,dc=bar'),
            new Dn('ou=Staff,dc=foo,dc=bar'),
        );
    }

    private function storedEntry(
        Container $container,
        string $dn,
    ): ?Entry {
        return $container->get(ReadEntryInterface::class)
            ->find(new Dn($dn));
    }

    private function assertRenameToDestIsRefused(Container $container): void
    {
        try {
            $container->get(WriteEntryInterface::class)->renameSubtree(
                new Dn('ou=src,dc=foo,dc=bar'),
                new Dn('ou=dest,dc=foo,dc=bar'),
            );
            self::fail('Renaming a subtree whose descendant lands on a taken DN should have been refused.');
        } catch (EntryAlreadyExistsException $e) {
            self::assertSame(
                [ResultCode::ENTRY_ALREADY_EXISTS, 'Entry already exists: ou=dest,dc=foo,dc=bar'],
                [$e->getCode(), $e->getMessage()],
            );
        }
    }

    /**
     * @return array<string, bool> whether an entry is stored at each DN
     */
    private function presence(
        Container $container,
        string ...$entryDNs,
    ): array {
        $presence = [];

        foreach ($entryDNs as $dn) {
            $presence[$dn] = $this->storedEntry(
                $container,
                $dn,
            ) !== null;
        }

        return $presence;
    }

    /**
     * @return list<string>
     */
    private function storedDNsUnder(
        Container $container,
        string $baseDn,
    ): array {
        $entryDNs = [];

        $stream = $container->get(ListEntryInterface::class)
            ->list(StorageListOptions::matchAll(new Dn($baseDn), false));
        foreach ($stream->entries() as $entry) {
            $entryDNs[] = $entry->getDn()->toString();
        }
        sort($entryDNs);

        return $entryDNs;
    }
}
