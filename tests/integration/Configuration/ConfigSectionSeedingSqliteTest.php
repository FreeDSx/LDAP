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
use FreeDSx\Ldap\Server\Config\SearchLimitsConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigSectionInitializer;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SearchLimitsSection;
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
        $this->start(new SearchLimitsConfig());
        $this->leaveAsAnOlderVersionWould('freeDSxLimitTime');

        $this->start(new SearchLimitsConfig(maxSearchTimeLimit: 42));

        self::assertSame(
            '42',
            $this->storedLimits()->get('freeDSxLimitTime')?->firstValue(),
        );
        self::assertTrue($this->storedLimits()
            ->get(ConfigSectionInitializer::SEEDED_SETTING)
            ?->has('freeDSxLimitTime'));
    }

    private function start(SearchLimitsConfig $limits): void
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
        $container = Container::forServer($this->options(new SearchLimitsConfig()));
        $container->get(WriteEntryInterface::class)->store($this->storedLimits()
            ->reset($setting)
            ->remove(
                ConfigSectionInitializer::SEEDED_SETTING,
                $setting,
            ));
    }

    private function storedLimits(): Entry
    {
        return Container::forServer($this->options(new SearchLimitsConfig()))
            ->get(ReadEntryInterface::class)
            ->find((new Dn(SearchLimitsSection::DN))->normalize())
            ?? throw new RuntimeException('The search limits entry is not stored.');
    }

    private function options(SearchLimitsConfig $limits): ServerOptions
    {
        return (new ServerOptions(TestServerOptions::database(PdoConfig::forSqlite($this->path))))
            ->setSearchLimitsConfig($limits);
    }
}
