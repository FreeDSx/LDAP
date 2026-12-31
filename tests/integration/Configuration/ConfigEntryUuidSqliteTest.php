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
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use PHPUnit\Framework\TestCase;
use Tests\Integration\FreeDSx\Ldap\Configuration\Concern\StoredConfigurationTrait;

use function array_filter;
use function array_map;
use function array_values;
use function in_array;

/**
 * Restarts a server on one database, as each start rewrites or reconciles the configuration entries it holds.
 */
final class ConfigEntryUuidSqliteTest extends TestCase
{
    use StoredConfigurationTrait;

    private const LEGACY_UUIDS = [
        ConfigDn::Shared->value => 'f5ddc0f1-0000-4000-8000-000000000002',
        ConfigDn::Limits->value => 'f5ddc0f1-0000-4000-8000-000000000003',
    ];

    public function test_every_configuration_entry_keeps_its_uuid_across_restarts(): void
    {
        $this->start();
        $first = $this->storedUuids();

        $this->start();

        self::assertNotContains(
            null,
            $first,
        );
        self::assertSame(
            $first,
            $this->storedUuids(),
        );
    }

    public function test_a_uuid_an_earlier_version_stored_is_kept_on_a_later_start(): void
    {
        $this->start();
        $writes = Container::forServer($this->defaultOptions())->get(WriteEntryInterface::class);
        foreach (self::LEGACY_UUIDS as $dn => $uuid) {
            $writes->store($this->storedOrFail($dn)->set(
                'entryUUID',
                $uuid,
            ));
        }

        $this->start();

        self::assertSame(
            self::LEGACY_UUIDS,
            [
                ConfigDn::Shared->value => $this->storedOrFail(ConfigDn::Shared->value)->getUuid(),
                ConfigDn::Limits->value => $this->storedOrFail(ConfigDn::Limits->value)->getUuid(),
            ],
        );
    }

    /**
     * @return list<string|null>
     */
    private function storedUuids(): array
    {
        // Only a replica creates the entries for its syncs and its own credential.
        return array_map(
            fn(ConfigDn $dn): ?string => $this->storedOrFail($dn->value)->getUuid(),
            array_values(array_filter(
                ConfigDn::cases(),
                static fn(ConfigDn $dn): bool => !in_array(
                    $dn,
                    [
                        ConfigDn::Sync,
                        ConfigDn::DataSync,
                        ConfigDn::NodeCredential,
                        ConfigDn::Schemas,
                    ],
                    true,
                ),
            )),
        );
    }
}
