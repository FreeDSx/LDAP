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
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSections;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SearchLimitsSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\DirectorySettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class DirectorySettingsTest extends TestCase
{
    private InMemoryStorage $storage;

    private DirectorySettings $subject;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
        $this->subject = new DirectorySettings(
            $this->storage,
            new ConfigSections([new SearchLimitsSection()]),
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
                ))->ownsAny(),
            ],
        );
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
