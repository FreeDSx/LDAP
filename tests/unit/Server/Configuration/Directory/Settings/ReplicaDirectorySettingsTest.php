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
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSections;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\PasswordSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\LimitsSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ReplicaDirectorySettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Logging\SharedConfigNotAdoptedReason;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\SharedSyncState;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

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
        $this->subject = new ReplicaDirectorySettings(
            $this->storage,
            new ConfigSections([
                new LimitsSection(),
                new PasswordSection(),
            ]),
            $this->sync,
        );
    }

    public function test_nothing_is_adopted_from_an_incomplete_copy(): void
    {
        $this->storeLimits('4');
        $this->storePassword();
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

    private function options(): ServerOptions
    {
        return TestServerOptions::defaults()->setLogger($this->logger);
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
