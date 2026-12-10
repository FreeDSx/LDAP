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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Section;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\ServerOptions;

/**
 * A section of the server's options that the directory owns as one entry in its cn=config tree.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface ConfigSectionInterface
{
    public function dn(): Dn;

    /**
     * The attribute of each setting the section holds, whether or not its entry carries a value for it.
     *
     * @return list<string>
     */
    public function settings(): array;

    /**
     * The entry first stored for the section, holding the values the options give it.
     */
    public function seed(ServerOptions $options): Entry;

    /**
     * @throws InvalidArgumentException when the entry holds a value the section does not accept
     */
    public function applyTo(
        ServerOptions $options,
        Entry $entry,
    ): void;

    /**
     * @throws InvalidArgumentException when the entry holds a value the section does not accept
     */
    public function assertValid(Entry $entry): void;
}
