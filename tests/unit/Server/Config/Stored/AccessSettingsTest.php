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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config\Stored;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class AccessSettingsTest extends TestCase
{
    public function test_no_one_but_the_manager_administers_by_default(): void
    {
        $subject = new AccessSettings();

        self::assertSame(
            [[], []],
            [$subject->getAdministrators(), $subject->getAdministratorGroups()],
        );
    }

    public function test_it_holds_the_entries_and_groups_given(): void
    {
        $subject = new AccessSettings(
            ['cn=admin,dc=foo,dc=bar'],
            ['cn=admins,dc=foo,dc=bar'],
        );

        self::assertSame(
            [
                ['cn=admin,dc=foo,dc=bar'],
                ['cn=admins,dc=foo,dc=bar'],
            ],
            [$subject->getAdministrators(), $subject->getAdministratorGroups()],
        );
    }

    #[DataProvider('refusedDnProvider')]
    public function test_an_administrator_must_name_an_entry_of_the_directory(string $dn): void
    {
        $this->expectException(InvalidArgumentException::class);

        new AccessSettings([$dn]);
    }

    #[DataProvider('refusedDnProvider')]
    public function test_an_administrators_group_must_name_an_entry_of_the_directory(string $dn): void
    {
        $this->expectException(InvalidArgumentException::class);

        new AccessSettings(administratorGroups: [$dn]);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function refusedDnProvider(): array
    {
        return [
            'not a dn' => ['admin'],
            'the root' => [''],
            'the manager' => ['cn=manager,cn=config'],
            'a registered node' => ['cn=site-a,cn=nodes,cn=shared'],
        ];
    }
}
