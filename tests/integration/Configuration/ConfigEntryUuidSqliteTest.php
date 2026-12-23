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
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function array_filter;
use function array_map;
use function array_values;
use function file_exists;
use function in_array;
use function sys_get_temp_dir;
use function tempnam;
use function unlink;

/**
 * Restarts a server on one database, as each start rewrites or reconciles the configuration entries it holds.
 */
final class ConfigEntryUuidSqliteTest extends TestCase
{
    private const LEGACY_UUIDS = [
        ConfigDn::Shared->value => 'f5ddc0f1-0000-4000-8000-000000000002',
        ConfigDn::Limits->value => 'f5ddc0f1-0000-4000-8000-000000000003',
    ];

    private string $path;

    protected function setUp(): void
    {
        $path = tempnam(
            sys_get_temp_dir(),
            'freedsx_config_uuid_',
        );
        self::assertIsString($path);
        $this->path = $path;
    }

    protected function tearDown(): void
    {
        foreach (['', '-wal', '-shm'] as $suffix) {
            if (file_exists($this->path . $suffix)) {
                unlink($this->path . $suffix);
            }
        }
    }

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
        $writes = Container::forServer($this->options())->get(WriteEntryInterface::class);
        foreach (self::LEGACY_UUIDS as $dn => $uuid) {
            $writes->store($this->stored($dn)->set(
                'entryUUID',
                $uuid,
            ));
        }

        $this->start();

        self::assertSame(
            self::LEGACY_UUIDS,
            [
                ConfigDn::Shared->value => $this->stored(ConfigDn::Shared->value)->getUuid(),
                ConfigDn::Limits->value => $this->stored(ConfigDn::Limits->value)->getUuid(),
            ],
        );
    }

    public function test_the_manager_links_to_its_system_policy(): void
    {
        $this->start();

        self::assertSame(
            [ConfigDn::ManagerPolicy->value],
            $this->stored(ConfigDn::Manager->value)->get('pwdPolicySubentry')?->getValues(),
        );
    }

    private function start(): void
    {
        Container::forServer($this->options())
            ->get(DirectoryPreparationInterface::class)
            ->prepareToServe();
    }

    /**
     * @return list<string|null>
     */
    private function storedUuids(): array
    {
        // Only a replica creates the entries for its syncs and its own credential.
        return array_map(
            fn(ConfigDn $dn): ?string => $this->stored($dn->value)->getUuid(),
            array_values(array_filter(
                ConfigDn::cases(),
                static fn(ConfigDn $dn): bool => !in_array(
                    $dn,
                    [
                        ConfigDn::Sync,
                        ConfigDn::DataSync,
                        ConfigDn::NodeCredential,
                    ],
                    true,
                ),
            )),
        );
    }

    private function stored(string $dn): Entry
    {
        return Container::forServer($this->options())
            ->get(ReadEntryInterface::class)
            ->find((new Dn($dn))->normalize())
            ?? throw new RuntimeException('The configuration entry is not stored.');
    }

    private function options(): ServerOptions
    {
        return new ServerOptions(TestServerOptions::database(PdoConfig::forSqlite($this->path)));
    }
}
