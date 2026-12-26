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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Section;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\AccessSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class AccessSectionTest extends TestCase
{
    private AccessSettings $settings;

    private AccessSection $subject;

    protected function setUp(): void
    {
        $this->settings = new AccessSettings(
            ['cn=admin,dc=foo,dc=bar', 'cn=other,dc=foo,dc=bar'],
            ['cn=admins,dc=foo,dc=bar'],
        );
        $this->subject = new AccessSection();
    }

    public function test_it_is_held_in_the_shared_configuration(): void
    {
        self::assertSame(
            ConfigDn::Access->value,
            $this->subject->dn()->toString(),
        );
    }

    public function test_the_seed_names_no_administrators_when_none_are_configured(): void
    {
        self::assertSame(
            [[], []],
            $this->storedBy($this->subject->seed(TestServerOptions::defaults())),
        );
    }

    public function test_the_seed_holds_the_configured_administrators(): void
    {
        $options = TestServerOptions::defaults();
        $options->getInitialSettings()->setAccess($this->settings);

        self::assertSame(
            [
                ['cn=admin,dc=foo,dc=bar', 'cn=other,dc=foo,dc=bar'],
                ['cn=admins,dc=foo,dc=bar'],
            ],
            $this->storedBy($this->subject->seed($options)),
        );
    }

    public function test_the_settings_are_read_back_from_the_entry_that_stores_them(): void
    {
        $settings = new ServedSettings(access: $this->settings);

        self::assertEquals(
            $settings,
            $this->subject->storedOver(
                new ServedSettings(),
                $this->subject->entryOf($settings),
            ),
        );
    }

    public function test_an_entry_naming_no_administrators_withdraws_the_ones_served(): void
    {
        self::assertEquals(
            new AccessSettings(),
            $this->subject->storedOver(
                new ServedSettings(access: $this->settings),
                $this->subject->entryOf(new ServedSettings()),
            )->access,
        );
    }

    /**
     * @return list<array<string>>
     */
    private function storedBy(Entry $entry): array
    {
        return [
            $entry->get(AccessSection::ADMINISTRATOR)?->getValues() ?? [],
            $entry->get(AccessSection::ADMINISTRATOR_GROUP)?->getValues() ?? [],
        ];
    }
}
