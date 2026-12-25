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
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\StringLdifLoader;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Config\InitialSettings;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntryInitializer;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function file_exists;
use function sys_get_temp_dir;
use function tempnam;
use function unlink;

/**
 * Seeds cn=config in a database each start reads afresh, as a server stores it across versions.
 */
final class ConfigSectionSeedingSqliteTest extends TestCase
{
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

    private string $path;

    protected function setUp(): void
    {
        $path = tempnam(
            sys_get_temp_dir(),
            'freedsx_config_seeding_',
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

    public function test_a_setting_an_older_version_never_stored_is_stored_on_the_next_start(): void
    {
        $this->start(new SearchLimitSettings());
        $this->leaveAsAnOlderVersionWould('freeDSxLimitTime');

        $this->start(new SearchLimitSettings(maxSearchTimeLimit: 42));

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
        $this->start(new SearchLimitSettings());
        (new LdapServer($this->options(new SearchLimitSettings())))
            ->applyChanges(new StringLdifLoader(self::SET_THEN_REMOVE_LINKED_VALUES));

        $this->start(new SearchLimitSettings(maxLinkedValues: 50));

        self::assertFalse($this->storedLimits()->has('freeDSxLimitLinkedValues'));
    }

    private function start(SearchLimitSettings $limits): void
    {
        Container::forServer($this->options($limits))
            ->get(DirectoryPreparationInterface::class)
            ->prepareToServe();
    }

    /**
     * Drops the setting's value and its mark, as a version predating the setting would have stored the entry.
     */
    private function leaveAsAnOlderVersionWould(string $setting): void
    {
        $container = Container::forServer($this->options(new SearchLimitSettings()));
        $container->get(WriteEntryInterface::class)->store($this->storedLimits()
            ->reset($setting)
            ->remove(
                SeededEntryInitializer::SEEDED_SETTING,
                $setting,
            ));
    }

    private function storedLimits(): Entry
    {
        return Container::forServer($this->options(new SearchLimitSettings()))
            ->get(ReadEntryInterface::class)
            ->find(ConfigDn::Limits->dn()->normalize())
            ?? throw new RuntimeException('The search limits entry is not stored.');
    }

    private function options(SearchLimitSettings $limits): ServerOptions
    {
        return new ServerOptions(
            TestServerOptions::database(PdoConfig::forSqlite($this->path)),
            initialSettings: new InitialSettings(searchLimits: $limits),
        );
    }
}
