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

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Entry;

use function array_filter;
use function array_map;
use function array_unique;
use function array_values;
use function in_array;

/**
 * Finds the settings asked for that the directory serves another value of, which excludes any left as shipped.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class OverriddenSettings
{
    /**
     * @param Entry $initial What the options would first store.
     * @param Entry $shipped What a server given no settings would first store.
     * @param Entry $served What the directory serves, spelled as the other two are.
     * @return list<string> The attribute of each one.
     */
    public static function between(
        Entry $initial,
        Entry $shipped,
        Entry $served,
    ): array {
        // A setting shipped with a value and given none is one asked for as well.
        $settings = array_unique(array_map(
            static fn(Attribute $attribute): string => $attribute->getName(),
            [
                ...$initial->getAttributes(),
                ...$shipped->getAttributes(),
            ],
        ));

        return array_values(array_filter(
            $settings,
            static fn(string $setting): bool => !in_array(
                $initial->get($setting)?->getValues(),
                [
                    $shipped->get($setting)?->getValues(),
                    $served->get($setting)?->getValues(),
                ],
                true,
            ),
        ));
    }
}
