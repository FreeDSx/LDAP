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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use PHPUnit\Framework\TestCase;

use function array_filter;
use function array_map;
use function array_values;
use function in_array;

final class ConfigDnTest extends TestCase
{
    public function test_every_entry_below_a_context_root_hangs_from_another_fixed_entry(): void
    {
        $orphans = array_filter(
            ConfigDn::cases(),
            static fn(ConfigDn $dn): bool => !in_array(
                $dn,
                [
                    ConfigDn::Root,
                    ConfigDn::Shared,
                ],
                true,
            ) && !self::hasFixedParent($dn),
        );

        self::assertSame(
            [],
            array_values(array_map(
                static fn(ConfigDn $dn): string => $dn->value,
                $orphans,
            )),
        );
    }

    public function test_an_entry_contains_itself_and_what_lies_beneath_it_whatever_the_spelling(): void
    {
        self::assertSame(
            [
                true,
                true,
                true,
                false,
                false,
            ],
            [
                ConfigDn::Shared->contains(ConfigDn::Shared->dn()),
                ConfigDn::Shared->contains(ConfigDn::Limits->dn()),
                ConfigDn::Shared->contains(new Dn('CN=Edge1,CN=Nodes,CN=Shared')),
                ConfigDn::Shared->contains(ConfigDn::Manager->dn()),
                ConfigDn::Shared->contains(ConfigDn::Root->dn()),
            ],
        );
    }

    private static function hasFixedParent(ConfigDn $dn): bool
    {
        $parent = $dn->dn()->getParent();

        if ($parent === null) {
            return false;
        }

        foreach (ConfigDn::cases() as $candidate) {
            if ($candidate->dn()->equals($parent)) {
                return true;
            }
        }

        return false;
    }
}
