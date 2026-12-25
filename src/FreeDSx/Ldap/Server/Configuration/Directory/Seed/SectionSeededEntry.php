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
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSectionInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\ServerOptions;

/**
 * A section's entry as one the server seeds from the initial settings.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SectionSeededEntry implements SeededEntryInterface
{
    public function __construct(private ConfigSectionInterface $section) {}

    public function dn(): Dn
    {
        return $this->section->dn();
    }

    public function settings(): array
    {
        return $this->section->settings();
    }

    public function seed(ServerOptions $options): Entry
    {
        return $this->section->seed($options);
    }

    public function overridden(
        Entry $stored,
        ServerOptions $options,
    ): array {
        $initial = ServedSettings::ofOptions($options);
        $served = $this->section->storedOver(
            $initial,
            $stored,
        );

        // Comparing what is served ignores a value spelled another way or a setting left to its default.
        return OverriddenSettings::between(
            $this->section->entryOf($initial),
            $this->section->entryOf(new ServedSettings()),
            $this->section->entryOf($served),
        );
    }

    public function assertValid(Entry $entry): void
    {
        $this->section->assertValid($entry);
    }
}
