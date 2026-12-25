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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\ServerOptions;

/**
 * An entry the server stores once from its configured options and leaves to the directory from then on.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface SeededEntryInterface
{
    public function dn(): Dn;

    /**
     * The attribute of each setting the entry is seeded with, whether or not it carries a value for it.
     *
     * @return list<string>
     */
    public function settings(): array;

    /**
     * The entry first stored, holding the values the options give it.
     */
    public function seed(ServerOptions $options): Entry;

    /**
     * The attribute of each setting the options give a value of their own that the stored entry serves another one of.
     *
     * @return list<string>
     *
     * @throws InvalidArgumentException when the stored entry holds a value the entry does not accept
     */
    public function overridden(
        Entry $stored,
        ServerOptions $options,
    ): array;

    /**
     * @throws InvalidArgumentException when a change leaves the entry holding a value it does not accept
     */
    public function assertValid(Entry $entry): void;
}
