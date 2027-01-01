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

namespace Tests\Integration\FreeDSx\Ldap\Storage\Concern;

use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\LdapClient;
use PDO;

/**
 * Which entries a rename locks in a database that locks rows.
 */
trait RenameLockTestsTrait
{
    public function testRenamingMostOfTheDirectoryDoesNotWaitForAWriteOutsideTheTree(): void
    {
        $this->asAdmin(function (LdapClient $admin): void {
            $admin->create($this->unit('busy'));
            $admin->create($this->unit('crew'));

            for ($i = 1; $i <= 60; $i++) {
                $admin->create($this->unit(
                    "team{$i}",
                    'ou=crew,dc=foo,dc=bar',
                ));
            }
        });
        $otherWrite = static::databaseConnection();
        $otherWrite->beginTransaction();
        $otherWrite->exec(
            "UPDATE entries SET attributes = attributes WHERE lc_dn_hash = UNHEX(SHA2('ou=busy,dc=foo,dc=bar', 256))",
        );

        try {
            $this->asAdmin(fn(LdapClient $admin) => $admin->rename(
                'ou=crew,dc=foo,dc=bar',
                'ou=staff',
            ));
        } finally {
            $otherWrite->rollBack();
        }

        self::assertNotNull($this->ldapClient()->read('ou=team60,ou=staff,dc=foo,dc=bar'));

        $this->asAdmin(function (LdapClient $admin): void {
            $admin->delete(
                'ou=staff,dc=foo,dc=bar',
                Controls::subtreeDelete(),
            );
            $admin->delete('ou=busy,dc=foo,dc=bar');
        });
    }

    abstract protected static function databaseConnection(): PDO;

    private function unit(
        string $name,
        string $parent = 'dc=foo,dc=bar',
    ): Entry {
        return Entry::fromArray(
            "ou={$name},{$parent}",
            [
                'ou' => $name,
                'objectClass' => 'organizationalUnit',
            ],
        );
    }
}
