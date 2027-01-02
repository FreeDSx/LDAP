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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Access;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\UnreadableEntryException;
use FreeDSx\Ldap\Server\Config\Stored\Access\StoredAccessRule;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\InitialEntryKindInterface;

use function array_map;

/**
 * The access rules as a kind of entry the directory stores.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AccessRuleKind implements InitialEntryKindInterface
{
    /**
     * @param list<StoredAccessRule> $configured
     */
    public function __construct(
        private StoredAccessRules $stored,
        private AccessRuleRegistrations $registrations,
        private array $configured,
    ) {}

    public function container(): ConfigDn
    {
        return ConfigDn::Access;
    }

    public function objectClass(): string
    {
        return AccessRuleEntry::OBJECT_CLASS;
    }

    public function configured(): array
    {
        return array_map(
            AccessRuleEntry::build(...),
            $this->configured,
        );
    }

    public function defaults(): array
    {
        return [];
    }

    /**
     * @throws UnreadableEntryException when a rule that may be a deny cannot be read
     */
    public function hasStored(): bool
    {
        return !$this->stored->read()->isEmpty();
    }

    /**
     * @throws UnreadableEntryException when a rule that may be a deny cannot be read
     */
    public function stored(): array
    {
        return array_map(
            AccessRuleEntry::build(...),
            $this->stored->read()->rules,
        );
    }

    public function assertValid(Entry $entry): void
    {
        $this->registrations->assertValid($entry);
    }
}
