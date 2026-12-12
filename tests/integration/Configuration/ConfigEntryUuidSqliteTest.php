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
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function array_map;
use function file_exists;
use function sys_get_temp_dir;
use function tempnam;
use function unlink;

/**
 * Restarts a server on one database, as each start rewrites or reconciles the cn=config entries it holds.
 */
final class ConfigEntryUuidSqliteTest extends TestCase
{
    private const CONFIG_DNS = [
        'cn=config',
        'cn=shared,cn=config',
        'cn=limits,cn=shared,cn=config',
        'cn=auth,cn=shared,cn=config',
        'cn=password,cn=shared,cn=config',
        'cn=replication,cn=shared,cn=config',
        'cn=nodes,cn=shared,cn=config',
        'cn=system policies,cn=config',
        'cn=manager,cn=system policies,cn=config',
        'cn=nodes,cn=system policies,cn=config',
        'cn=manager,cn=config',
    ];

    private const LEGACY_UUIDS = [
        'cn=shared,cn=config' => 'f5ddc0f1-0000-4000-8000-000000000002',
        'cn=limits,cn=shared,cn=config' => 'f5ddc0f1-0000-4000-8000-000000000003',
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
                'cn=shared,cn=config' => $this->stored('cn=shared,cn=config')->getUuid(),
                'cn=limits,cn=shared,cn=config' => $this->stored('cn=limits,cn=shared,cn=config')->getUuid(),
            ],
        );
    }

    public function test_the_manager_links_to_its_system_policy(): void
    {
        $this->start();

        self::assertSame(
            ['cn=manager,cn=system policies,cn=config'],
            $this->stored('cn=manager,cn=config')->get('pwdPolicySubentry')?->getValues(),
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
        return array_map(
            fn(string $dn): ?string => $this->stored($dn)->getUuid(),
            self::CONFIG_DNS,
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
