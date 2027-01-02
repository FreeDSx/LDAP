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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Seed;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\UnreadableEntryException;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;

/**
 * One kind of entry that the directory stores any number of beneath another, such as a rule.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface InitialEntryKindInterface
{
    /**
     * The entry that those of this kind are stored beneath.
     */
    public function container(): ConfigDn;

    public function objectClass(): string;

    /**
     * @return list<Entry> Each one for the first start to store.
     *
     * @throws UnreadableEntryException when one cannot be loaded
     */
    public function configured(): array;

    /**
     * @return list<Entry> Each one a server given no settings would first store.
     */
    public function defaults(): array;

    /**
     * Whether the directory stores one, readable or not.
     *
     * @throws InvalidArgumentException when one that may not be left out cannot be read
     */
    public function hasStored(): bool;

    /**
     * @return list<Entry> Each readable one as the server would first store it.
     *
     * @throws InvalidArgumentException when one that may not be left out cannot be read
     */
    public function stored(): array;

    /**
     * @throws OperationException when the entry is not one the server can use
     */
    public function assertValid(Entry $entry): void;
}
