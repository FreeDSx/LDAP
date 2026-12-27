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
use FreeDSx\Ldap\Server\Config\Stored\Access\StoredAccessRule;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;

use function array_map;
use function array_unique;
use function count;
use function usort;

/**
 * Who administers the directory and the access rules it stores.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class AccessSettings
{
    /**
     * @var list<StoredAccessRule>
     */
    private array $rules;

    /**
     * @param list<string> $administrators The DN of each entry that administers the directory.
     * @param list<string> $administratorGroups The DN of each group whose members administer the directory.
     * @param list<AccessRule> $rules
     *
     * @throws InvalidArgumentException when a DN names no entry of the directory, or a rule is unusable or shares a name
     */
    public function __construct(
        private readonly array $administrators = [],
        private readonly array $administratorGroups = [],
        array $rules = [],
    ) {
        foreach ([...$administrators, ...$administratorGroups] as $dn) {
            self::assertNamesDirectoryEntry($dn);
        }

        $this->rules = self::inOrder(...array_map(
            static fn(AccessRule $rule): StoredAccessRule => $rule->toStored(),
            $rules,
        ));
        self::assertNamedApart(...$this->rules);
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
     * The rules in the order they are evaluated.
     *
     * @internal
     *
     * @return list<StoredAccessRule>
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
    public function withRules(StoredAccessRule ...$rules): self
    {
        $settings = clone $this;
        $settings->rules = self::inOrder(...$rules);

        return $settings;
    }

    /**
     * @return list<StoredAccessRule>
     */
    private static function inOrder(StoredAccessRule ...$rules): array
    {
        usort(
            $rules,
            StoredAccessRule::compare(...),
        );

        return $rules;
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function assertNamedApart(StoredAccessRule ...$rules): void
    {
        $names = array_map(
            static fn(StoredAccessRule $rule): string => AccessRuleEntry::dnOf($rule)->normalize()->toString(),
            $rules,
        );

        if (count(array_unique($names)) !== count($names)) {
            throw new InvalidArgumentException('Each access rule must have a name of its own.');
        }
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
