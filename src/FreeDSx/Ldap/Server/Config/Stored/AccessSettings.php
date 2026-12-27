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

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;

use function usort;

/**
 * Who administers the directory and the access rules it stores.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class AccessSettings
{
    /**
     * @var list<AccessRule>
     */
    private array $rules;

    /**
     * @param list<string> $administrators The DN of each entry that administers the directory.
     * @param list<string> $administratorGroups The DN of each group whose members administer the directory.
     * @param AccessRule ...$rules Set by the server from what the directory stores.
     *
     * @throws InvalidArgumentException when a DN is invalid, empty, or within cn=config or cn=shared
     */
    public function __construct(
        private array $administrators = [],
        private array $administratorGroups = [],
        AccessRule ...$rules,
    ) {
        foreach ([...$administrators, ...$administratorGroups] as $dn) {
            self::assertNamesDirectoryEntry($dn);
        }

        usort(
            $rules,
            AccessRule::compare(...),
        );
        $this->rules = $rules;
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
     * The rules the directory stores, in the order they are evaluated.
     *
     * @internal
     *
     * @return list<AccessRule>
     */
    public function getRules(): array
    {
        return $this->rules;
    }

    /**
     * The same administrators with the rules the directory stores.
     *
     * @internal
     */
    public function withRules(AccessRule ...$rules): self
    {
        return new self(
            $this->administrators,
            $this->administratorGroups,
            ...$rules,
        );
    }

    /**
     * The manager needs no naming, and a node may never administer the directory.
     *
     * @throws InvalidArgumentException
     */
    private static function assertNamesDirectoryEntry(string $dn): void
    {
        if (ConfigDn::isOutside($dn)) {
            return;
        }

        throw new InvalidArgumentException(
            'An administrator or administrators group must be the DN of an entry outside cn=config and cn=shared.',
        );
    }
}
