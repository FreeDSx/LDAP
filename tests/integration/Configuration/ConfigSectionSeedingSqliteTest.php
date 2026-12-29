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

namespace Tests\Integration\FreeDSx\Ldap\Configuration;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Config\InitialSettings;
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntryInitializer;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Integration\FreeDSx\Ldap\Configuration\Concern\StoredConfigurationTrait;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

/**
 * Seeds cn=config in a database each start reads afresh, as a server stores it across versions.
 */
final class ConfigSectionSeedingSqliteTest extends TestCase
{
    use StoredConfigurationTrait;

    private const SET_THEN_REMOVE_LINKED_VALUES = <<<LDIF
        dn: cn=limits,cn=shared
        changetype: modify
        replace: freeDSxLimitLinkedValues
        freeDSxLimitLinkedValues: 100
        -

        dn: cn=limits,cn=shared
        changetype: modify
        delete: freeDSxLimitLinkedValues
        -
        LDIF;

    public function test_a_setting_an_older_version_never_stored_is_stored_on_the_next_start(): void
    {
        $this->start();
        $this->leaveAsAnOlderVersionWould('freeDSxLimitTime');

        $this->start($this->options(new SearchLimitSettings(maxSearchTimeLimit: 42)));

        self::assertSame(
            '42',
            $this->storedLimits()->get('freeDSxLimitTime')?->firstValue(),
        );
        self::assertTrue($this->storedLimits()
            ->get(SeededEntryInitializer::SEEDED_SETTING)
            ?->has('freeDSxLimitTime'));
    }

    public function test_a_setting_the_manager_set_and_removed_stays_removed_once_a_value_is_configured(): void
    {
        $this->start();
        $this->replay(self::SET_THEN_REMOVE_LINKED_VALUES);

        $this->start($this->options(new SearchLimitSettings(maxLinkedValues: 50)));

        self::assertFalse($this->storedLimits()->has('freeDSxLimitLinkedValues'));
    }

    /**
     * Drops the setting's value and its mark, as a version predating the setting would have stored the entry.
     */
    private function leaveAsAnOlderVersionWould(string $setting): void
    {
        $container = Container::forServer($this->defaultOptions());
        $container->get(WriteEntryInterface::class)->store($this->storedLimits()
            ->reset($setting)
            ->remove(
                SeededEntryInitializer::SEEDED_SETTING,
                $setting,
            ));
    }

    private function storedLimits(): Entry
    {
        return $this->storedOrFail(ConfigDn::Limits->value);
    }

    private function options(SearchLimitSettings $limits): ServerOptions
    {
        return new ServerOptions(
            TestServerOptions::database($this->database->config()),
            initialSettings: new InitialSettings(searchLimits: $limits),
        );
    }
}
