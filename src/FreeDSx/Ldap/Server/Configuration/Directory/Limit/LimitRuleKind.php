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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Limit;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\UnreadableRuleException;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleKindInterface;

use function array_map;

/**
 * The search limit rules as a kind of rule the directory stores.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class LimitRuleKind implements RuleKindInterface
{
    public function __construct(
        private StoredLimitRules $stored,
        private LimitRuleRegistrations $registrations,
    ) {}

    public function container(): ConfigDn
    {
        return ConfigDn::Limits;
    }

    public function objectClass(): string
    {
        return LimitRuleEntry::OBJECT_CLASS;
    }

    /**
     * @throws UnreadableRuleException when any rule cannot be read
     */
    public function hasStored(): bool
    {
        return $this->stored->read() !== [];
    }

    /**
     * @throws UnreadableRuleException when any rule cannot be read
     */
    public function stored(): array
    {
        return array_map(
            LimitRuleEntry::build(...),
            $this->stored->read(),
        );
    }

    public function assertValid(Entry $entry): void
    {
        $this->registrations->assertValid($entry);
    }
}
