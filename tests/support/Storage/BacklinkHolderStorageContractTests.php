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
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Control\Sorting\SortingControl;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\DeferredLinksInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkedValueLookupInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Backend\StorageReadBackend;
use FreeDSx\Ldap\Server\Config\Storage\StorageConfigInterface;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function array_map;
use function array_values;
use function iterator_to_array;
use function str_starts_with;
use function strtolower;

/**
 * Which holders of a linked value a store counts toward the back-link of the entry it names.
 *
 * @mixin \PHPUnit\Framework\TestCase
 */
trait BacklinkHolderStorageContractTests
{
    public function test_a_value_held_through_an_auxiliary_class_is_not_a_back_link(): void
    {
        $container = $this->backlinkHolderContainer();
        $this->storeHolder(
            $container,
            'admin',
            ['person', 'extensibleObject'],
            'cn=writer,dc=example,dc=com',
        );
        $this->storeHolder(
            $container,
            'staff',
            ['groupOfNames'],
            'cn=writer,dc=example,dc=com',
        );

        self::assertSame(
            [
                ['cn=writer,dc=example,dc=com'],
                ['cn=staff,dc=example,dc=com'],
                [],
                ['writer'],
            ],
            [
                array_values($container->get(ReadEntryInterface::class)->find(
                    (new Dn('cn=admin,dc=example,dc=com'))->normalize(),
                )?->get('member')?->getValues() ?? []),
                $this->backlinksOf(
                    $container,
                    'cn=writer,dc=example,dc=com',
                ),
                $this->backlinkMatches(
                    $container,
                    Filters::equal(
                        'memberOf',
                        'cn=admin,dc=example,dc=com',
                    ),
                ),
                $this->backlinkMatches(
                    $container,
                    Filters::equal(
                        'memberOf',
                        'cn=staff,dc=example,dc=com',
                    ),
                ),
            ],
        );
    }

    public function test_a_holder_counts_once_it_is_a_group_and_stops_once_it_is_not(): void
    {
        $container = $this->backlinkHolderContainer();
        $this->storeHolder(
            $container,
            'admin',
            ['person', 'extensibleObject'],
            'cn=writer,dc=example,dc=com',
        );
        $this->storeHolder(
            $container,
            'admin',
            ['groupOfNames'],
            'cn=writer,dc=example,dc=com',
            LinkDelta::untouched(),
        );
        $asGroup = $this->backlinksOf(
            $container,
            'cn=writer,dc=example,dc=com',
        );

        $this->storeHolder(
            $container,
            'admin',
            ['person', 'extensibleObject'],
            'cn=writer,dc=example,dc=com',
            LinkDelta::untouched(),
        );

        self::assertSame(
            [
                ['cn=admin,dc=example,dc=com'],
                [],
            ],
            [
                $asGroup,
                $this->backlinksOf(
                    $container,
                    'cn=writer,dc=example,dc=com',
                ),
            ],
        );
    }

    public function test_a_value_naming_an_entry_stored_later_counts_only_when_its_holder_is_a_group(): void
    {
        $container = $this->backlinkHolderContainer();
        $this->storeHolder(
            $container,
            'admin',
            ['person', 'extensibleObject'],
            'cn=late,dc=example,dc=com',
        );
        $this->storeHolder(
            $container,
            'staff',
            ['groupOfNames'],
            'cn=late,dc=example,dc=com',
        );
        $this->storePerson(
            $container,
            'late',
        );

        self::assertSame(
            ['cn=staff,dc=example,dc=com'],
            $this->backlinksOf(
                $container,
                'cn=late,dc=example,dc=com',
            ),
        );
    }

    public function test_a_value_naming_an_entry_stored_later_counts_by_what_its_holder_is_when_that_entry_arrives(): void
    {
        $container = $this->backlinkHolderContainer();
        $this->storeHolder(
            $container,
            'admin',
            ['groupOfNames'],
            'cn=late,dc=example,dc=com',
        );
        $this->storeHolder(
            $container,
            'staff',
            ['person', 'extensibleObject'],
            'cn=late,dc=example,dc=com',
        );
        $this->storeHolder(
            $container,
            'admin',
            ['person', 'extensibleObject'],
            'cn=late,dc=example,dc=com',
            LinkDelta::untouched(),
        );
        $this->storeHolder(
            $container,
            'staff',
            ['groupOfNames'],
            'cn=late,dc=example,dc=com',
            LinkDelta::untouched(),
        );
        $this->storePerson(
            $container,
            'late',
        );

        self::assertSame(
            ['cn=staff,dc=example,dc=com'],
            $this->backlinksOf(
                $container,
                'cn=late,dc=example,dc=com',
            ),
        );
    }

    public function test_a_held_back_value_counts_only_when_its_holder_is_a_group(): void
    {
        $container = $this->backlinkHolderContainer();
        $writer = $container->get(WriteEntryInterface::class);
        $deferred = $container->get(DeferredLinksInterface::class);
        $holders = [
            'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' => ['admin', ['person', 'extensibleObject']],
            'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb' => ['staff', ['groupOfNames']],
        ];

        foreach ($holders as $uuid => [$name, $classes]) {
            $deferred->deferLinks(
                $uuid,
                $this->holderEntry(
                    $name,
                    $classes,
                    'cn=writer,dc=example,dc=com',
                )->set(
                    'entryUUID',
                    $uuid,
                ),
                static function (
                    Entry $entry,
                    LinkDelta $links,
                ) use ($writer): void {
                    $writer->store(
                        $entry,
                        links: $links,
                    );
                },
            );
        }
        $deferred->linkDeferred();

        self::assertSame(
            ['cn=staff,dc=example,dc=com'],
            $this->backlinksOf(
                $container,
                'cn=writer,dc=example,dc=com',
            ),
        );
    }

    public function test_a_sort_on_a_back_link_ignores_a_holder_that_is_not_a_group(): void
    {
        $container = $this->backlinkHolderContainer();
        $this->storePerson(
            $container,
            'reader',
        );
        $this->storeHolder(
            $container,
            'zeta',
            ['groupOfNames'],
            'cn=reader,dc=example,dc=com',
        );
        $this->storeHolder(
            $container,
            'alpha',
            ['person', 'extensibleObject'],
            'cn=writer,dc=example,dc=com',
        );

        self::assertSame(
            ['reader', 'writer'],
            $this->backlinkMatches(
                $container,
                Filters::or(
                    Filters::equal(
                        'cn',
                        'reader',
                    ),
                    Filters::equal(
                        'cn',
                        'writer',
                    ),
                ),
                new SortKey('memberOf'),
            ),
        );
    }

    public function test_a_capped_list_of_a_back_link_counts_only_holders_that_are_groups(): void
    {
        $container = $this->backlinkHolderContainer();
        $this->storePerson(
            $container,
            'reader',
        );

        // A reader over the cap sends the other entries' back-links through a read of their own.
        foreach (['zeta', 'omega'] as $group) {
            $this->storeHolder(
                $container,
                $group,
                ['groupOfNames'],
                'cn=reader,dc=example,dc=com',
            );
        }
        $this->storeHolder(
            $container,
            'admin',
            ['person', 'extensibleObject'],
            'cn=writer,dc=example,dc=com',
        );
        $this->storeHolder(
            $container,
            'staff',
            ['groupOfNames'],
            'cn=writer,dc=example,dc=com',
        );
        $entries = $container->get(ListEntryInterface::class)->list(StorageListOptions::matchAll(
            new Dn('dc=example,dc=com'),
            subtree: true,
            projection: new EntryProjection(
                linkCap: 1,
                backlinks: ['memberof'],
            ),
        ))->entries();
        $read = [];

        foreach ($entries as $entry) {
            foreach ($entry->getAttributes() as $attribute) {
                if (str_starts_with(strtolower($attribute->getDescription()), 'memberof')) {
                    $read[(string) $entry->get('cn')?->firstValue()][$attribute->getDescription()] = array_values(
                        $attribute->getValues(),
                    );
                }
            }
        }

        self::assertSame(
            ['memberOf' => ['cn=staff,dc=example,dc=com']],
            $read['writer'] ?? [],
        );
    }

    abstract protected function backlinkHolderStorage(): StorageConfigInterface;

    /**
     * A container over the host's store holding the base entry and the writer.
     */
    private function backlinkHolderContainer(): Container
    {
        $container = KeyedNamingContexts::in(Container::forServer(
            TestServerOptions::unvalidatedCore()->setDatabaseConfig(
                TestServerOptions::database($this->backlinkHolderStorage()),
            ),
        ));
        $container->get(WriteEntryInterface::class)->store(EntryFixture::withUuid(Entry::fromArray(
            'dc=example,dc=com',
            ['objectClass' => ['domain'], 'dc' => ['example']],
        )));
        $this->storePerson(
            $container,
            'writer',
        );

        return $container;
    }

    private function storePerson(
        Container $container,
        string $name,
    ): void {
        $container->get(WriteEntryInterface::class)->store(EntryFixture::withUuid(Entry::fromArray(
            "cn=$name,dc=example,dc=com",
            ['objectClass' => ['person'], 'cn' => [$name], 'sn' => [$name]],
        )));
    }

    /**
     * @param list<string> $classes
     */
    private function storeHolder(
        Container $container,
        string $name,
        array $classes,
        string $member,
        LinkDelta $links = new LinkDelta(),
    ): void {
        $entry = $this->holderEntry(
            $name,
            $classes,
            $member,
        );
        $stored = $container->get(ReadEntryInterface::class)->find($entry->getDn()->normalize());

        $container->get(WriteEntryInterface::class)->store(
            $stored === null
                ? EntryFixture::withUuid($entry)
                : $entry->set(
                    'entryUUID',
                    ...$stored->get('entryUUID')?->getValues() ?? [],
                ),
            links: $links,
        );
    }

    /**
     * @param list<string> $classes
     */
    private function holderEntry(
        string $name,
        array $classes,
        string $member,
    ): Entry {
        return Entry::fromArray(
            "cn=$name,dc=example,dc=com",
            ['objectClass' => $classes, 'cn' => [$name], 'sn' => [$name], 'member' => [$member]],
        );
    }

    /**
     * @return list<string>
     */
    private function backlinksOf(
        Container $container,
        string $dn,
    ): array {
        return $container->get(LinkedValueLookupInterface::class)->linkValues(
            new Dn($dn),
            'memberOf',
        );
    }

    /**
     * The cn of each entry the filter matches, in the order the sort key put them.
     *
     * @return list<string>
     */
    private function backlinkMatches(
        Container $container,
        FilterInterface $filter,
        ?SortKey $sortKey = null,
    ): array {
        $controls = $sortKey === null
            ? new ControlBag()
            : new ControlBag(new SortingControl($sortKey));
        $request = (new SearchRequest(
            $filter,
            'cn',
        ))
            ->base('dc=example,dc=com')
            ->useSubtreeScope();
        $entries = $container->get(StorageReadBackend::class)->search(
            $request,
            SubentryVisibility::All,
            $controls,
        )->entries();

        return array_values(array_map(
            static fn(Entry $entry): string => (string) $entry->get('cn')?->firstValue(),
            iterator_to_array(
                $entries,
                false,
            ),
        ));
    }
}
