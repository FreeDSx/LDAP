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

use FreeDSx\Ldap\Server\Config\InitialSettings;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Config\Stored\EntryLimitSettings;
use FreeDSx\Ldap\Server\Config\Stored\PasswordSettings;
use FreeDSx\Ldap\Server\Config\Stored\ReplicationSettings;
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\SharedConfigAdoption;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class ServedSettingsTest extends TestCase
{
    public function test_options_left_as_shipped_give_the_default_of_every_setting(): void
    {
        self::assertEquals(
            new ServedSettings(),
            ServedSettings::ofOptions(TestServerOptions::defaults()),
        );
    }

    public function test_every_group_of_the_initial_settings_is_held(): void
    {
        $settings = new ServedSettings(
            auth: new AuthSettings(allowAnonymous: true),
            passwords: new PasswordSettings(maxPasswordValues: 3),
            searchLimits: new SearchLimitSettings(maxSearchSize: 1),
            entryLimits: new EntryLimitSettings(maxAttributeValues: 20),
            replication: new ReplicationSettings(pollInterval: 0.05),
        );
        $options = TestServerOptions::defaults()->setInitialSettings(new InitialSettings(
            auth: $settings->auth,
            passwords: $settings->passwords,
            searchLimits: $settings->searchLimits,
            entryLimits: $settings->entryLimits,
            replication: $settings->replication,
        ));

        self::assertEquals(
            $settings,
            ServedSettings::ofOptions($options),
        );
    }

    public function test_each_setting_given_takes_the_place_of_its_own(): void
    {
        $replaced = new ServedSettings(
            auth: new AuthSettings(allowAnonymous: true),
            passwords: new PasswordSettings(maxPasswordValues: 2),
            searchLimits: new SearchLimitSettings(maxSearchSize: 2),
            entryLimits: new EntryLimitSettings(maxAttributeValues: 20),
            replication: new ReplicationSettings(pollInterval: 2.0),
            adoption: new SharedConfigAdoption(),
        );

        self::assertEquals(
            $replaced,
            (new ServedSettings())->with(
                auth: $replaced->auth,
                passwords: $replaced->passwords,
                searchLimits: $replaced->searchLimits,
                entryLimits: $replaced->entryLimits,
                replication: $replaced->replication,
                adoption: $replaced->adoption,
            ),
        );
    }

    public function test_every_setting_not_given_is_kept(): void
    {
        $settings = new ServedSettings(
            auth: new AuthSettings(allowAnonymous: true),
            passwords: new PasswordSettings(maxPasswordValues: 2),
            searchLimits: new SearchLimitSettings(maxSearchSize: 2),
            entryLimits: new EntryLimitSettings(maxAttributeValues: 20),
            replication: new ReplicationSettings(pollInterval: 2.0),
            adoption: new SharedConfigAdoption(),
        );

        self::assertEquals(
            $settings,
            $settings->with(),
        );
    }
}
