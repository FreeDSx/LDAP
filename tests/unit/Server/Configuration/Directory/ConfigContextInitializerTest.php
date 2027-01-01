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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\UnlockedRows;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\ChangeRecorder;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\HeldAdds;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeRecord;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextBuilder;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextInitializer;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigEntryWriter;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class ConfigContextInitializerTest extends TestCase
{
    private InMemoryStorage $storage;

    private InMemoryChangeJournal $journal;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
        $this->journal = new InMemoryChangeJournal();
    }

    public function test_the_first_start_journals_the_shared_entries_but_not_the_node_local_ones(): void
    {
        $this->start();

        self::assertSame(
            [
                ConfigDn::Shared->value,
                ConfigDn::Nodes->value,
                ConfigDn::PasswordPolicies->value,
            ],
            $this->journaledDNs(),
        );
    }

    public function test_a_start_that_changes_nothing_journals_nothing(): void
    {
        $this->start();
        $latest = $this->journal->latestSeq();

        $this->start();

        self::assertSame(
            $latest,
            $this->journal->latestSeq(),
        );
    }

    public function test_a_start_that_rebuilds_a_shared_entry_journals_it(): void
    {
        $this->start();
        $this->storage->remove(ConfigDn::Nodes->dn());
        $latest = $this->journal->latestSeq();

        $this->start();

        self::assertSame(
            [ConfigDn::Nodes->value],
            $this->journaledDNs($latest),
        );
    }

    public function test_an_entry_missing_from_the_directory_is_built_on_the_next_start(): void
    {
        $this->start();
        $this->storage->remove(new Dn(ConfigDn::Shared->value));

        $this->start();

        self::assertNotNull($this->storage->find((new Dn(ConfigDn::Shared->value))->normalize()));
    }

    public function test_each_entry_keeps_the_uuid_it_was_first_given_across_starts(): void
    {
        $this->start();
        $first = $this->storedUuids();

        $this->start();

        self::assertSame(
            $first,
            $this->storedUuids(),
        );
    }

    public function test_two_servers_give_the_same_configuration_entry_different_uuids(): void
    {
        $this->start();
        $first = $this->storedUuids();
        $this->storage = EntryFixture::inMemoryStorage();

        $this->start();

        self::assertSame(
            [],
            array_intersect(
                $first,
                $this->storedUuids(),
            ),
        );
    }

    private function start(): void
    {
        (new ConfigContextInitializer(
            new ConfigContextBuilder(),
            new ConfigEntryWriter(
                $this->storage,
                $this->storage,
                $this->storage,
                new UnlockedRows($this->storage),
                new ChangeRecorder(
                    $this->journal,
                    NamingContextRegistry::forServer(),
                    new HeldAdds(),
                ),
            ),
            $this->storage,
        ))->initialize();
    }

    /**
     * @return list<string>
     */
    private function journaledDNs(int $afterSeq = 0): array
    {
        return array_map(
            static fn(ChangeRecord $record): string => $record->change->dn->toString(),
            [...$this->journal->read($afterSeq)],
        );
    }

    /**
     * @return list<string|null>
     */
    private function storedUuids(): array
    {
        return array_map(
            fn(string $dn): ?string => $this->storage->find((new Dn($dn))->normalize())?->getUuid(),
            [ConfigDn::Root->value, ConfigDn::Shared->value],
        );
    }
}
