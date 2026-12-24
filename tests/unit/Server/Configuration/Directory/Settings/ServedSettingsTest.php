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

use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use FreeDSx\Ldap\Server\Config\ConfidentialityRequirement;
use FreeDSx\Ldap\Server\Config\SearchLimitsConfig;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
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

    public function test_every_configured_setting_is_held(): void
    {
        $options = TestServerOptions::provider()
            ->setRequireAuthentication(false)
            ->setAllowAnonymous(true)
            ->setRequireConfidentiality(ConfidentialityRequirement::CredentialBind)
            ->setSearchLimitsConfig(new SearchLimitsConfig(
                maxSearchSize: 1,
                maxSearchTimeLimit: 2,
                maxSearchPageSize: 3,
                maxSearchLookthrough: 4,
                maxSearchPagedLookthrough: 5,
                maxSearchVlvLookthrough: 6,
                maxPagingSessions: 7,
                maxLinkedValues: 8,
            ))
            ->setChangeJournalConfig(new ChangeJournalConfig(new RetentionPolicy(maxRecords: 100)));
        $options->getPasswordConfig()
            ->setAllowPreHashedPasswords(true)
            ->setReportAccountLock(true)
            ->setMaxPasswordValues(3)
            ->setLastSuccessPrecision(300);
        $options->getReplicationConfig()
            ->getProvider()
            ?->setPollInterval(0.05)
            ->setRequireConfidentiality(false);

        self::assertEquals(
            new ServedSettings(
                auth: new AuthSettings(
                    requireAuthentication: false,
                    allowAnonymous: true,
                    requireConfidentiality: ConfidentialityRequirement::CredentialBind,
                ),
                passwords: new PasswordSettings(
                    allowPreHashedPasswords: true,
                    reportAccountLock: true,
                    maxPasswordValues: 3,
                    lastSuccessPrecision: 300,
                ),
                searchLimits: new SearchLimitSettings(
                    maxSearchSize: 1,
                    maxSearchTimeLimit: 2,
                    maxSearchPageSize: 3,
                    maxSearchLookthrough: 4,
                    maxSearchPagedLookthrough: 5,
                    maxSearchVlvLookthrough: 6,
                    maxPagingSessions: 7,
                    maxLinkedValues: 8,
                ),
                replication: new ReplicationSettings(
                    requireConfidentiality: false,
                    pollInterval: 0.05,
                    retention: new RetentionPolicy(maxRecords: 100),
                ),
            ),
            ServedSettings::ofOptions($options),
        );
    }

    public function test_a_replica_holds_its_configured_forward_interval(): void
    {
        $options = TestServerOptions::defaults()->setReplicationConfig(TestServerOptions::replicaRole());
        $options->getConsumerConfig()?->setForwardInterval(0.25);

        self::assertSame(
            0.25,
            ServedSettings::ofOptions($options)
                ->replication
                ->getForwardInterval(),
        );
    }

    public function test_each_setting_given_takes_the_place_of_its_own(): void
    {
        $replaced = new ServedSettings(
            auth: new AuthSettings(allowAnonymous: true),
            passwords: new PasswordSettings(maxPasswordValues: 2),
            searchLimits: new SearchLimitSettings(maxSearchSize: 2),
            replication: new ReplicationSettings(pollInterval: 2.0),
            adoption: new SharedConfigAdoption(),
        );

        self::assertEquals(
            $replaced,
            (new ServedSettings())->with(
                auth: $replaced->auth,
                passwords: $replaced->passwords,
                searchLimits: $replaced->searchLimits,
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
            replication: new ReplicationSettings(pollInterval: 2.0),
            adoption: new SharedConfigAdoption(),
        );

        self::assertEquals(
            $settings,
            $settings->with(),
        );
    }
}
