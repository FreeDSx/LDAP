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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Config\SearchLimitsConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSections;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\PasswordSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SearchLimitsSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ReplicaDirectorySettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\SharedConfigAdoptions;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Logging\SharedConfigNotAdoptedReason;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class ReplicaDirectorySettingsTest extends TestCase
{
    private InMemoryStorage $storage;

    private SharedConfigAdoptions $adoptions;

    private RecordingLogger $logger;

    private ReplicaDirectorySettings $subject;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
        $this->adoptions = new SharedConfigAdoptions();
        $this->logger = new RecordingLogger();
        $this->subject = new ReplicaDirectorySettings(
            $this->storage,
            new ConfigSections([
                new SearchLimitsSection(),
                new PasswordSection(),
            ]),
            $this->adoptions,
        );
    }

    public function test_every_section_held_from_the_provider_is_adopted(): void
    {
        $this->storeLimits('4');
        $this->storePassword();
        $options = $this->options();

        $this->subject->applyTo($options);

        self::assertSame(
            [
                4,
                true,
                [],
            ],
            [
                $options->getSearchLimitsConfig()->getMaxSearchSize(),
                $this->adoptions->of($options)?->isComplete(),
                $this->logger->events(),
            ],
        );
    }

    public function test_a_section_the_replica_holds_no_copy_of_is_not_adopted_and_logged_as_missing(): void
    {
        $this->storeLimits('4');
        $options = $this->options();

        $this->subject->applyTo($options);

        self::assertSame(
            [
                4,
                [ConfigDn::Password->value],
                [SharedConfigNotAdoptedReason::Missing->value],
            ],
            [
                $options->getSearchLimitsConfig()->getMaxSearchSize(),
                $this->unadoptedOf($options),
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
        $limits = new SearchLimitsConfig(maxSearchSize: 9);
        $options = $this->options()->setSearchLimitsConfig($limits);

        $this->subject->applyTo($options);

        self::assertSame(
            [
                $limits,
                [ConfigDn::Limits->value],
                [SharedConfigNotAdoptedReason::Invalid->value],
            ],
            [
                $options->getSearchLimitsConfig(),
                $this->unadoptedOf($options),
                $this->logger->valuesOf(
                    ServerEvent::SharedConfigNotAdopted,
                    EventContext::REASON,
                ),
            ],
        );
    }

    public function test_each_options_object_keeps_the_adoption_it_was_served_with(): void
    {
        $before = $this->options();
        $this->subject->applyTo($before);
        $this->storeLimits('4');
        $this->storePassword();
        $after = $this->options();

        $this->subject->applyTo($after);

        self::assertSame(
            [
                false,
                true,
            ],
            [
                $this->adoptions->of($before)?->isComplete(),
                $this->adoptions->of($after)?->isComplete(),
            ],
        );
    }

    private function options(): ServerOptions
    {
        return TestServerOptions::defaults()->setLogger($this->logger);
    }

    /**
     * @return list<string>
     */
    private function unadoptedOf(ServerOptions $options): array
    {
        $unadopted = [];

        foreach ($this->adoptions->of($options)->unadopted ?? [] as $dn) {
            $unadopted[] = $dn->toString();
        }

        return $unadopted;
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
