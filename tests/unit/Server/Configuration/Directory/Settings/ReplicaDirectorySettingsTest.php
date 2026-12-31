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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Config\Stored\Limit\SearchLimitRule;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\StoredAccessRules;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Limit\StoredLimitRules;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSectionInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSections;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\PasswordSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\LimitsSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ReplicaDirectorySettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Logging\SharedConfigNotAdoptedReason;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\SharedSyncState;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\AccessRuleFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\LimitRuleFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

use function array_column;
use function array_values;

final class ReplicaDirectorySettingsTest extends TestCase
{
    private InMemoryStorage $storage;

    private RecordingLogger $logger;

    private SharedSyncState $sync;

    private ReplicaDirectorySettings $subject;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
        $this->logger = new RecordingLogger();
        $this->sync = new SharedSyncState(
            $this->storage,
            $this->storage,
        );
        $this->sync->markComplete();
        $this->subject = $this->reading(
            new LimitsSection(),
            new PasswordSection(),
        );
    }

    public function test_the_providers_access_rules_are_adopted(): void
    {
        $this->storeLimits('4');
        $this->storePassword();
        $this->storage->store(EntryFixture::withUuid(AccessRuleFixture::deny('hide everything')));

        $served = $this->subject->servedOver($this->options());

        self::assertSame(
            [
                ['hide everything'],
                true,
            ],
            [
                array_column(
                    $served->access->getRules(),
                    'name',
                ),
                $served->adoption?->isComplete(),
            ],
        );
    }

    public function test_an_unreadable_deny_is_logged_and_leaves_the_rules_not_adopted(): void
    {
        $this->storeLimits('4');
        $this->storePassword();
        $this->storage->store(EntryFixture::withUuid(AccessRuleFixture::deny(
            'from a later version',
            [AccessRuleEntry::RIGHT => ['teleport']],
        )));

        $served = $this->subject->servedOver($this->options());

        self::assertSame(
            [
                [ConfigDn::Access->value],
                [AccessRuleFixture::dn('from a later version')],
                [SharedConfigNotAdoptedReason::Invalid->value],
            ],
            [
                self::unadoptedOf($served),
                $this->logger->valuesOf(
                    ServerEvent::SharedConfigNotAdopted,
                    EventContext::DN,
                ),
                $this->logger->valuesOf(
                    ServerEvent::SharedConfigNotAdopted,
                    EventContext::REASON,
                ),
            ],
        );
    }

    public function test_an_unreadable_allow_is_logged_and_served_without(): void
    {
        $this->storeLimits('4');
        $this->storePassword();
        $this->storage->store(EntryFixture::withUuid(AccessRuleFixture::allow(
            'from a later version',
            [AccessRuleEntry::RIGHT => ['teleport']],
        )));

        $served = $this->subject->servedOver($this->options());

        self::assertSame(
            [
                [],
                true,
                [SharedConfigNotAdoptedReason::Skipped->value],
            ],
            [
                $served->access->getRules(),
                $served->adoption?->isComplete(),
                $this->logger->valuesOf(
                    ServerEvent::SharedConfigNotAdopted,
                    EventContext::REASON,
                ),
            ],
        );
    }

    public function test_the_providers_search_limit_rules_are_adopted_in_place_of_its_own(): void
    {
        $this->storeLimits('4');
        $this->storePassword();
        $this->storage->store(EntryFixture::withUuid(LimitRuleFixture::entry('hr sync')));

        $served = $this->subject->servedOver($this->optionsLiftingTheSizeLimit());

        self::assertSame(
            [
                ['hr sync'],
                true,
            ],
            [
                array_column(
                    $served->searchLimits->getRules(),
                    'name',
                ),
                $served->adoption?->isComplete(),
            ],
        );
    }

    public function test_an_unreadable_search_limit_rule_is_logged_and_leaves_the_limits_not_adopted(): void
    {
        $this->storeLimits('4');
        $this->storePassword();
        $this->storage->store(EntryFixture::withUuid(LimitRuleFixture::entry(
            'from a later version',
            [LimitRuleFixture::SIZE => ['some']],
        )));

        $served = $this->subject->servedOver($this->optionsLiftingTheSizeLimit());

        self::assertSame(
            [
                [],
                [ConfigDn::Limits->value],
                [LimitRuleFixture::dn('from a later version')],
                [SharedConfigNotAdoptedReason::Invalid->value],
            ],
            [
                $served->searchLimits->getRules(),
                self::unadoptedOf($served),
                $this->logger->valuesOf(
                    ServerEvent::SharedConfigNotAdopted,
                    EventContext::DN,
                ),
                $this->logger->valuesOf(
                    ServerEvent::SharedConfigNotAdopted,
                    EventContext::REASON,
                ),
            ],
        );
    }

    public function test_nothing_is_adopted_from_an_incomplete_copy(): void
    {
        $this->storeLimits('4');
        $this->storePassword();
        $this->storage->store(EntryFixture::withUuid(AccessRuleFixture::deny('hide everything')));
        $this->sync->markPartial();

        $options = $this->options();
        $options->getInitialSettings()
            ->setSearchLimits(new SearchLimitSettings(maxSearchSize: 9))
            ->setAccess(new AccessSettings(['cn=admin,dc=foo,dc=bar']));

        $served = $this->subject->servedOver($options);

        self::assertEquals(
            [
                9,
                new AccessSettings(),
                [ConfigDn::Shared->value],
                true,
                [SharedConfigNotAdoptedReason::Incomplete->value],
            ],
            [
                $served->searchLimits->getMaxSearchSize(),
                $served->access,
                self::unadoptedOf($served),
                $served->adoption?->isCopyPartial,
                $this->logger->valuesOf(
                    ServerEvent::SharedConfigNotAdopted,
                    EventContext::REASON,
                ),
            ],
        );
    }

    public function test_nothing_is_adopted_when_a_refresh_begins_while_the_copy_is_read(): void
    {
        $limits = $this->createStub(ConfigSectionInterface::class);
        $limits->method('dn')
            ->willReturn(ConfigDn::Limits->dn());
        $limits->method('storedOver')
            ->willReturnCallback(function (ServedSettings $served): ServedSettings {
                $this->sync->markPartial();

                return $served->with(searchLimits: new SearchLimitSettings(maxSearchSize: 4));
            });
        $this->storeLimits('4');
        $options = $this->options();
        $options->getInitialSettings()->setSearchLimits(new SearchLimitSettings(maxSearchSize: 9));

        $served = $this->reading($limits)->servedOver($options);

        self::assertSame(
            [
                9,
                [ConfigDn::Shared->value],
                true,
            ],
            [
                $served->searchLimits->getMaxSearchSize(),
                self::unadoptedOf($served),
                $served->adoption?->isCopyPartial,
            ],
        );
    }

    public function test_every_section_held_from_the_provider_is_adopted(): void
    {
        $this->storeLimits('4');
        $this->storePassword();

        $served = $this->subject->servedOver($this->options());

        self::assertSame(
            [
                4,
                true,
                [],
            ],
            [
                $served->searchLimits->getMaxSearchSize(),
                $served->adoption?->isComplete(),
                $this->logger->events(),
            ],
        );
    }

    public function test_a_section_the_replica_holds_no_copy_of_is_not_adopted_and_logged_as_missing(): void
    {
        $this->storeLimits('4');

        $served = $this->subject->servedOver($this->options());

        self::assertSame(
            [
                4,
                [ConfigDn::Password->value],
                [SharedConfigNotAdoptedReason::Missing->value],
            ],
            [
                $served->searchLimits->getMaxSearchSize(),
                self::unadoptedOf($served),
                $this->logger->valuesOf(
                    ServerEvent::SharedConfigNotAdopted,
                    EventContext::REASON,
                ),
            ],
        );
    }

    public function test_a_section_with_a_value_the_replica_refuses_is_not_adopted_and_logged_as_invalid(): void
    {
        $this->storeLimits('not-a-number');
        $this->storePassword();

        $options = $this->options();
        $options->getInitialSettings()->setSearchLimits(new SearchLimitSettings(maxSearchSize: 9));

        $served = $this->subject->servedOver($options);

        self::assertSame(
            [
                9,
                [ConfigDn::Limits->value],
                [SharedConfigNotAdoptedReason::Invalid->value],
            ],
            [
                $served->searchLimits->getMaxSearchSize(),
                self::unadoptedOf($served),
                $this->logger->valuesOf(
                    ServerEvent::SharedConfigNotAdopted,
                    EventContext::REASON,
                ),
            ],
        );
    }

    public function test_without_the_providers_administrators_it_admits_none_of_its_own(): void
    {
        $options = $this->options();
        $options->getInitialSettings()->setAccess(new AccessSettings(
            ['cn=admin,dc=foo,dc=bar'],
            ['cn=admins,dc=foo,dc=bar'],
        ));

        self::assertEquals(
            new AccessSettings(),
            $this->subject->servedOver($options)->access,
        );
    }

    public function test_an_unreadable_schema_set_leaves_the_schemas_not_adopted_and_the_shipped_ones_served(): void
    {
        $this->storeLimits('4');
        $this->storePassword();
        $this->storage->store(EntryFixture::withUuid(SchemaSetFixture::entry(
            'acme',
            ['( broken'],
        )));

        $served = $this->subject->servedOver($this->options());

        self::assertEquals(
            [
                [ConfigDn::Schemas->value],
                [SchemaSetFixture::dn('acme')],
                [SharedConfigNotAdoptedReason::Invalid->value],
                $this->options()->getSchema(),
            ],
            [
                self::unadoptedOf($served),
                $this->logger->valuesOf(
                    ServerEvent::SharedConfigNotAdopted,
                    EventContext::DN,
                ),
                $this->logger->valuesOf(
                    ServerEvent::SharedConfigNotAdopted,
                    EventContext::REASON,
                ),
                $this->subject->servedSchema()->schema,
            ],
        );
    }

    private function reading(ConfigSectionInterface ...$sections): ReplicaDirectorySettings
    {
        return new ReplicaDirectorySettings(
            $this->storage,
            new ConfigSections(array_values($sections)),
            $this->sync,
            new StoredAccessRules($this->storage),
            new StoredLimitRules($this->storage),
            SchemaSetFixture::servedFrom($this->storage),
        );
    }

    private function options(): ServerOptions
    {
        return TestServerOptions::defaults()->setLogger($this->logger);
    }

    private function optionsLiftingTheSizeLimit(): ServerOptions
    {
        $options = $this->options();
        $options->getInitialSettings()->setSearchLimits(new SearchLimitSettings(rules: [
            SearchLimitRule::for(
                'configured',
                order: 10,
                limits: new SearchLimits(maxSearchSize: 0),
            )->to(RuleSubject::anyone()),
        ]));

        return $options;
    }

    /**
     * @return list<string>
     */
    private static function unadoptedOf(ServedSettings $served): array
    {
        return array_map(
            static fn(Dn $dn): string => $dn->toString(),
            $served->adoption->unadopted ?? [],
        );
    }

    private function storeLimits(string $size): void
    {
        $this->storeSection(
            ConfigDn::Limits->value,
            ['freeDSxLimitSize' => [$size]],
            '7c9e6679-7425-40de-944b-e07fc1f90ae7',
        );
    }

    private function storePassword(): void
    {
        $this->storeSection(
            ConfigDn::Password->value,
            [],
            '16fd2706-8baf-433b-82eb-8c7fada847da',
        );
    }

    /**
     * @param array<string, list<string>> $settings
     */
    private function storeSection(
        string $dn,
        array $settings,
        string $uuid,
    ): void {
        $this->storage->store(Entry::fromArray(
            $dn,
            [
                'objectClass' => [
                    'top',
                    'freeDSxServerConfig',
                ],
                'entryUUID' => [$uuid],
                ...$settings,
            ],
        ));
    }
}
