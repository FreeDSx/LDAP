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

/**
 * The sections of the options the directory owns, each one entry in cn=shared whose change the server reloads.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ConfigSections
{
    /**
     * @param list<ConfigSectionInterface> $sections
     */
    public function __construct(private array $sections = []) {}

    /**
     * @return list<ConfigSectionInterface>
     */
    public function all(): array
    {
        return $this->sections;
    }

    /**
     * Whether the DN is that of a section or a rule beneath one.
     */
    public function holdSettingsAt(Dn $dn): bool
    {
        foreach ($this->sections as $section) {
            if ($dn->isDescendantOf($section->dn())) {
                return true;
            }
        }

        return false;
    }
}
