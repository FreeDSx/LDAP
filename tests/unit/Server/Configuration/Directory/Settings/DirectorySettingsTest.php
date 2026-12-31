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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Settings;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\StoredAccessRules;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Limit\StoredLimitRules;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSections;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\LimitsSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\DirectorySettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Logging\SharedConfigNotAdoptedReason;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\AccessRuleFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\LimitRuleFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

use function array_column;

final class DirectorySettingsTest extends TestCase
{
    private InMemoryStorage $storage;

    private DirectorySettings $subject;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
        $this->subject = new DirectorySettings(
            $this->storage,
            new ConfigSections([new LimitsSection()]),
            new StoredAccessRules($this->storage),
            new StoredLimitRules($this->storage),
            SchemaSetFixture::servedFrom($this->storage),
        );
    }

    public function test_a_stored_section_takes_the_place_of_the_configured_one(): void
    {
        $this->storeMaxSearchSize('4');
        $options = self::optionsWithMaxSearchSize(9);

        self::assertSame(
            [4, 9],
            [
                $this->subject
                    ->servedOver($options)
                    ->searchLimits
                    ->getMaxSearchSize(),
                $options->getInitialSettings()->getSearchLimits()->getMaxSearchSize(),
            ],
        );
    }

    public function test_a_section_with_no_stored_entry_is_served_as_configured(): void
    {
        $options = self::optionsWithMaxSearchSize(9);

        self::assertEquals(
            ServedSettings::ofOptions($options),
            $this->subject->servedOver($options),
        );
    }

    public function test_a_stored_value_its_section_does_not_accept_is_refused(): void
    {
        $this->storeMaxSearchSize('-1');

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('freeDSxLimitSize');

        $this->subject->servedOver(TestServerOptions::defaults());
    }

    public function test_only_settings_with_a_section_are_owned_by_the_directory(): void
    {
        self::assertSame(
            [true, false],
            [
                $this->subject->ownsAny(),
                (new DirectorySettings(
                    $this->storage,
                    new ConfigSections(),
                    new StoredAccessRules($this->storage),
                    new StoredLimitRules($this->storage),
                    SchemaSetFixture::servedFrom($this->storage),
                ))->ownsAny(),
            ],
        );
    }

    public function test_the_stored_access_rules_are_served_with_the_configured_administrators(): void
    {
        $this->storage->store(EntryFixture::withUuid(AccessRuleFixture::deny('hide everything')));
        $options = TestServerOptions::defaults();
        $options->getInitialSettings()->setAccess(new AccessSettings(['cn=admin,dc=foo,dc=bar']));

        $access = $this->subject
            ->servedOver($options)
            ->access;

        self::assertSame(
            [
                ['cn=admin,dc=foo,dc=bar'],
                ['hide everything'],
            ],
            [
                $access->getAdministrators(),
                array_column(
                    $access->getRules(),
                    'name',
                ),
            ],
        );
    }

    public function test_an_unreadable_allow_is_logged_and_served_without(): void
    {
        $logger = new RecordingLogger();
        $this->storage->store(EntryFixture::withUuid(AccessRuleFixture::allow(
            'from a later version',
            [AccessRuleEntry::RIGHT => ['teleport']],
        )));

        $served = $this->subject->servedOver(TestServerOptions::defaults()->setLogger($logger));

        self::assertSame(
            [
                [],
                [AccessRuleFixture::dn('from a later version')],
                [SharedConfigNotAdoptedReason::Skipped->value],
            ],
            [
                $served->access->getRules(),
                $logger->valuesOf(
                    ServerEvent::SharedConfigNotAdopted,
                    EventContext::DN,
                ),
                $logger->valuesOf(
                    ServerEvent::SharedConfigNotAdopted,
                    EventContext::REASON,
                ),
            ],
        );
    }

    public function test_an_unreadable_deny_is_refused(): void
    {
        $this->storage->store(EntryFixture::withUuid(AccessRuleFixture::deny(
            'from a later version',
            [AccessRuleEntry::RIGHT => ['teleport']],
        )));

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(AccessRuleFixture::dn('from a later version'));

        $this->subject->servedOver(TestServerOptions::defaults());
    }

    public function test_the_stored_search_limit_rules_are_served_with_the_stored_limits(): void
    {
        $this->storeMaxSearchSize('4');
        $this->storage->store(EntryFixture::withUuid(LimitRuleFixture::entry('hr sync')));

        $limits = $this->subject
            ->servedOver(TestServerOptions::defaults())
            ->searchLimits;

        self::assertSame(
            [
                4,
                ['hr sync'],
            ],
            [
                $limits->getMaxSearchSize(),
                array_column(
                    $limits->getRules(),
                    'name',
                ),
            ],
        );
    }

    public function test_an_unreadable_search_limit_rule_is_refused(): void
    {
        $this->storage->store(EntryFixture::withUuid(LimitRuleFixture::entry(
            'from a later version',
            [LimitRuleFixture::SIZE => ['some']],
        )));

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(LimitRuleFixture::dn('from a later version'));

        $this->subject->servedOver(TestServerOptions::defaults());
    }

    public function test_an_unreadable_schema_set_is_refused(): void
    {
        $this->storage->store(EntryFixture::withUuid(SchemaSetFixture::entry(
            'acme',
            ['( broken'],
        )));

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(SchemaSetFixture::dn('acme'));

        $this->subject->servedSchema();
    }

    /**
     * @param non-negative-int $size
     */
    private static function optionsWithMaxSearchSize(int $size): ServerOptions
    {
        $options = TestServerOptions::defaults();
        $options->getInitialSettings()->setSearchLimits(new SearchLimitSettings(maxSearchSize: $size));

        return $options;
    }

    private function storeMaxSearchSize(string $size): void
    {
        $this->storage->store(Entry::fromArray(
            ConfigDn::Limits->value,
            [
                'objectClass' => ['top', 'freeDSxServerConfig', 'freeDSxLimits'],
                'cn' => ['limits'],
                'entryUUID' => ['7c9e6679-7425-40de-944b-e07fc1f90ae7'],
                'freeDSxLimitSize' => [$size],
            ],
        ));
    }
}
