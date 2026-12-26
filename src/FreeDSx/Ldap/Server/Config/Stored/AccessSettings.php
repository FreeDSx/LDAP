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

namespace FreeDSx\Ldap\Server\Config\Stored;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;

/**
 * Who administers the directory.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class AccessSettings
{
    /**
     * @param list<string> $administrators The DN of each entry that administers the directory.
     * @param list<string> $administratorGroups The DN of each group whose members administer the directory.
     *
     * @throws InvalidArgumentException when a DN is invalid, empty, or within cn=config or cn=shared
     */
    public function __construct(
        private array $administrators = [],
        private array $administratorGroups = [],
    ) {
        foreach ([...$administrators, ...$administratorGroups] as $dn) {
            self::assertNamesDirectoryEntry($dn);
        }
    }

    /**
     * @return list<string>
     */
    public function getAdministrators(): array
    {
        return $this->administrators;
    }

    /**
     * @return list<string>
     */
    public function getAdministratorGroups(): array
    {
        return $this->administratorGroups;
    }

    /**
     * The manager needs no naming, and a node may never administer the directory.
     *
     * @throws InvalidArgumentException
     */
    private static function assertNamesDirectoryEntry(string $dn): void
    {
        $isDirectoryEntry = $dn !== ''
            && Dn::isValid($dn)
            && !ConfigDn::Root->contains(new Dn($dn))
            && !ConfigDn::Shared->contains(new Dn($dn));

        if ($isDirectoryEntry) {
            return;
        }

        throw new InvalidArgumentException(
            'An administrator or administrators group must be the DN of an entry outside cn=config and cn=shared.',
        );
    }
}
