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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\UnlockedRows;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\EntryAlreadyExistsException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\ChangeRecorder;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\HeldAdds;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeRecord;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigEntryWriter;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class ConfigEntryWriterTest extends TestCase
{
    private const UUID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

    private InMemoryStorage $storage;

    private InMemoryChangeJournal $journal;

    private ConfigEntryWriter $subject;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
        $this->journal = new InMemoryChangeJournal();
        $this->subject = new ConfigEntryWriter(
            $this->storage,
            $this->storage,
            $this->storage,
            new UnlockedRows($this->storage),
            new ChangeRecorder(
                $this->journal,
                NamingContextRegistry::forServer(),
                new HeldAdds(),
            ),
        );
    }

    public function test_an_inserted_entry_is_journaled_as_an_add(): void
    {
        $this->subject->insert($this->section('one'));

        self::assertSame(
            [ChangeType::Add],
            $this->journaledTypes(),
        );
    }

    public function test_an_insert_refused_for_a_taken_name_journals_nothing(): void
    {
        $this->storage->store($this->section('one'));

        try {
            $this->subject->insert($this->section('one'));
            self::fail('The insert should have been refused.');
        } catch (EntryAlreadyExistsException) {
            self::assertSame(
                [],
                $this->journaledTypes(),
            );
        }
    }

    public function test_storing_an_entry_the_directory_lacks_is_journaled_as_an_add(): void
    {
        $this->subject->store($this->section('one'));

        self::assertSame(
            [ChangeType::Add],
            $this->journaledTypes(),
        );
    }

    public function test_storing_what_the_directory_already_holds_journals_nothing(): void
    {
        $this->storage->store($this->section(
            'one',
            'two',
        ));

        $this->subject->store($this->section(
            'two',
            'one',
        ));

        self::assertSame(
            [],
            $this->journaledTypes(),
        );
    }

    public function test_storing_numeric_values_the_directory_holds_in_another_order_journals_nothing(): void
    {
        $this->storage->store($this->section(
            '01',
            '1',
        ));

        $this->subject->store($this->section(
            '1',
            '01',
        ));

        self::assertSame(
            [],
            $this->journaledTypes(),
        );
    }

    public function test_storing_a_changed_entry_is_journaled_as_a_modify(): void
    {
        $this->storage->store($this->section('one'));

        $this->subject->store($this->section(
            'one',
            'two',
        ));

        self::assertSame(
            [ChangeType::Modify],
            $this->journaledTypes(),
        );
    }

    private function section(string ...$descriptions): Entry
    {
        return Entry::fromArray(
            ConfigDn::Limits->value,
            [
                'objectClass' => ['top', 'extensibleObject'],
                'cn' => ['limits'],
                'description' => $descriptions,
                'entryUUID' => [self::UUID],
            ],
        );
    }

    /**
     * @return list<ChangeType>
     */
    private function journaledTypes(): array
    {
        return array_map(
            static fn(ChangeRecord $record): ChangeType => $record->change->changeType,
            [...$this->journal->read()],
        );
    }
}
