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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Seed;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\UnlockedRows;
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigEntryWriter;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\LimitsSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SectionSeededEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntryInitializer;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class SeededEntryInitializerTest extends TestCase
{
    private InMemoryStorage $storage;

    private RecordingLogger $logger;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
        $this->logger = new RecordingLogger();
    }

    public function test_the_first_start_stores_the_configured_search_limits(): void
    {
        $this->start($this->optionsWithMaxSearchSize(7));

        self::assertSame(
            '7',
            $this->storedMaxSearchSize(),
        );
    }

    public function test_a_later_start_keeps_the_search_limits_the_directory_holds(): void
    {
        $this->start($this->optionsWithMaxSearchSize(7));
        $this->start($this->optionsWithMaxSearchSize(3));

        self::assertSame(
            '7',
            $this->storedMaxSearchSize(),
        );
    }

    public function test_a_later_start_with_other_configured_limits_reports_each_one_the_directory_overrides(): void
    {
        $this->start($this->optionsWithMaxSearchSize(7));

        $this->start($this->optionsWithLimits(new SearchLimitSettings(
            maxSearchSize: 3,
            maxPagingSessions: 5,
        )));

        self::assertSame(
            [
                [ConfigDn::Limits->value],
                [['freeDSxLimitSize', 'freeDSxLimitPagingSessions']],
            ],
            [
                $this->logger->valuesOf(
                    ServerEvent::ConfigOverridden,
                    EventContext::DN,
                ),
                $this->logger->valuesOf(
                    ServerEvent::ConfigOverridden,
                    EventContext::SETTINGS,
                ),
            ],
        );
    }

    public function test_a_later_start_with_the_same_configured_limits_reports_nothing(): void
    {
        $this->start($this->optionsWithMaxSearchSize(7));
        $this->start($this->optionsWithMaxSearchSize(7));

        self::assertSame(
            [],
            $this->logger->valuesOf(
                ServerEvent::ConfigOverridden,
                EventContext::DN,
            ),
        );
    }

    public function test_a_later_start_with_the_shipped_limits_reports_nothing(): void
    {
        $this->start($this->optionsWithMaxSearchSize(7));
        $this->start(TestServerOptions::defaults());

        self::assertSame(
            [],
            $this->logger->valuesOf(
                ServerEvent::ConfigOverridden,
                EventContext::DN,
            ),
        );
    }

    public function test_the_first_start_marks_every_setting_it_stores_a_value_for_as_seeded(): void
    {
        $this->start($this->optionsWithLimits(new SearchLimitSettings(maxLinkedValues: 50)));

        self::assertSame(
            (new LimitsSection())->settings(),
            $this->storedEntry()->get(SeededEntryInitializer::SEEDED_SETTING)?->getValues(),
        );
    }

    public function test_the_first_start_leaves_a_setting_it_stores_no_value_for_unmarked(): void
    {
        $this->start($this->optionsWithMaxSearchSize(7));

        self::assertNotContains(
            'freeDSxLimitLinkedValues',
            $this->storedEntry()->get(SeededEntryInitializer::SEEDED_SETTING)?->getValues() ?? [],
        );
    }

    public function test_each_server_gives_a_seeded_entry_a_uuid_of_its_own(): void
    {
        $this->start($this->optionsWithMaxSearchSize(7));
        $first = $this->storedEntry()->get('entryUUID')?->firstValue();

        $this->storage = EntryFixture::inMemoryStorage();
        $this->start($this->optionsWithMaxSearchSize(7));

        self::assertNotNull($first);
        self::assertNotSame(
            $first,
            $this->storedEntry()->get('entryUUID')?->firstValue(),
        );
    }

    public function test_a_later_start_keeps_the_uuid_the_seeded_entry_was_given(): void
    {
        $this->start($this->optionsWithMaxSearchSize(7));
        $first = $this->storedEntry()->get('entryUUID')?->firstValue();

        $this->start($this->optionsWithMaxSearchSize(3));

        self::assertNotNull($first);
        self::assertSame(
            $first,
            $this->storedEntry()->get('entryUUID')?->firstValue(),
        );
    }

    public function test_a_setting_first_stored_without_a_value_is_stored_once_a_value_is_configured(): void
    {
        $this->start($this->optionsWithMaxSearchSize(7));

        $this->start($this->optionsWithLimits(new SearchLimitSettings(
            maxSearchSize: 7,
            maxLinkedValues: 50,
        )));

        self::assertSame(
            '50',
            $this->storedEntry()->get('freeDSxLimitLinkedValues')?->firstValue(),
        );
    }

    public function test_a_later_start_stores_the_configured_value_of_a_setting_the_entry_was_never_seeded_with(): void
    {
        $this->start($this->optionsWithMaxSearchSize(7));
        $this->leaveAsAnOlderVersionWould('freeDSxLimitTime');

        $this->start($this->optionsWithLimits(new SearchLimitSettings(
            maxSearchSize: 7,
            maxSearchTimeLimit: 42,
        )));

        self::assertSame(
            '42',
            $this->storedEntry()->get('freeDSxLimitTime')?->firstValue(),
        );
        self::assertTrue($this->storedEntry()
            ->get(SeededEntryInitializer::SEEDED_SETTING)
            ?->has('freeDSxLimitTime'));
    }

    public function test_a_value_the_entry_holds_for_a_setting_it_was_never_marked_with_is_kept(): void
    {
        $this->start($this->optionsWithMaxSearchSize(7));
        $this->storage->store($this->storedEntry()->remove(
            SeededEntryInitializer::SEEDED_SETTING,
            'freeDSxLimitSize',
        ));

        $this->start($this->optionsWithMaxSearchSize(3));

        self::assertSame(
            '7',
            $this->storedMaxSearchSize(),
        );
    }

    public function test_a_newly_seeded_setting_is_not_reported_as_overridden(): void
    {
        $this->start($this->optionsWithMaxSearchSize(7));
        $this->leaveAsAnOlderVersionWould('freeDSxLimitTime');

        $this->start($this->optionsWithLimits(new SearchLimitSettings(
            maxSearchSize: 7,
            maxSearchTimeLimit: 42,
        )));

        self::assertSame(
            [],
            $this->logger->valuesOf(
                ServerEvent::ConfigOverridden,
                EventContext::DN,
            ),
        );
    }

    public function test_a_setting_a_manager_removed_stays_absent_on_a_later_start(): void
    {
        $this->start($this->optionsWithMaxSearchSize(7));
        $this->storage->store($this->storedEntry()->reset('freeDSxLimitSize'));

        $this->start($this->optionsWithMaxSearchSize(7));

        self::assertNull($this->storedMaxSearchSize());
    }

    public function test_a_later_start_with_every_setting_seeded_leaves_the_entry_as_stored(): void
    {
        $this->start($this->optionsWithMaxSearchSize(7));
        $before = $this->storedEntry()->toArray();

        $this->start($this->optionsWithMaxSearchSize(7));

        self::assertSame(
            $before,
            $this->storedEntry()->toArray(),
        );
    }

    /**
     * Drops the setting's value and its mark, as a version predating the setting would have stored the entry.
     */
    private function leaveAsAnOlderVersionWould(string $setting): void
    {
        $this->storage->store($this->storedEntry()
            ->reset($setting)
            ->remove(
                SeededEntryInitializer::SEEDED_SETTING,
                $setting,
            ));
    }

    private function start(ServerOptions $options): void
    {
        (new SeededEntryInitializer(
            new ConfigEntryWriter(
                $this->storage,
                $this->storage,
                $this->storage,
                new UnlockedRows($this->storage),
            ),
            $this->storage,
            [new SectionSeededEntry(new LimitsSection())],
            $options,
            new EventLogger(
                $this->logger,
                $options->getEventLogPolicy(),
            ),
        ))->initialize();
    }

    /**
     * @param non-negative-int $maxSearchSize
     */
    private function optionsWithMaxSearchSize(int $maxSearchSize): ServerOptions
    {
        return $this->optionsWithLimits(new SearchLimitSettings(maxSearchSize: $maxSearchSize));
    }

    private function optionsWithLimits(SearchLimitSettings $limits): ServerOptions
    {
        $options = TestServerOptions::defaults();
        $options->getInitialSettings()->setSearchLimits($limits);

        return $options;
    }

    private function storedMaxSearchSize(): ?string
    {
        return $this->storedEntry()
            ->get('freeDSxLimitSize')
            ?->firstValue();
    }

    private function storedEntry(): Entry
    {
        return $this->storage->find(ConfigDn::Limits->dn()->normalize())
            ?? throw new RuntimeException('The search limits entry is not stored.');
    }
}
