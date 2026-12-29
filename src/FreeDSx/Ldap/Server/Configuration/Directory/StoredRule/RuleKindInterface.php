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

namespace FreeDSx\Ldap\Server\Configuration\Directory\StoredRule;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;

/**
 * One kind of rule that the directory stores beneath a settings entry.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface RuleKindInterface
{
    /**
     * The settings entry its rules are stored beneath.
     */
    public function container(): ConfigDn;

    public function objectClass(): string;

    /**
     * Whether the directory stores a rule, readable or not.
     *
     * @throws InvalidArgumentException when one that may not be left out cannot be read
     */
    public function hasStored(): bool;

    /**
     * @return list<Entry> Each readable rule as the server would first store it.
     *
     * @throws InvalidArgumentException when one that may not be left out cannot be read
     */
    public function stored(): array;

    /**
     * @throws OperationException when the entry is not a rule the server can use
     */
    public function assertValid(Entry $entry): void;
}
