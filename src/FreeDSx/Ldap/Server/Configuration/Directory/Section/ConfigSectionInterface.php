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
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\ServerOptions;

/**
 * A group of the server's settings that the directory owns as one entry in its cn=shared tree.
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
     * The entry that stores the section's group of the given settings.
     */
    public function entryOf(ServedSettings $settings): Entry;

    /**
     * The given settings with the section's group as the entry stores it, each absent setting at its default.
     *
     * @throws InvalidArgumentException when the entry holds a value the section does not accept
     */
    public function storedOver(
        ServedSettings $settings,
        Entry $entry,
    ): ServedSettings;

    /**
     * @throws InvalidArgumentException when the entry holds a value the section does not accept
     */
    public function assertValid(Entry $entry): void;
}
