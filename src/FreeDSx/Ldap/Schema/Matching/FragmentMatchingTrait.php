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

namespace FreeDSx\Ldap\Schema\Matching;

use function str_ends_with;
use function str_starts_with;
use function strlen;
use function strpos;

/**
 * Shared byte-exact ordered fragment matching for substring assertions.
 */
trait FragmentMatchingTrait
{
    /**
     * Whether the value holds the fragments byte-exact, in order and without overlapping.
     *
     * @param list<string> $any
     */
    private static function fragmentsMatch(
        string $value,
        ?string $initial,
        array $any,
        ?string $final,
    ): bool {
        if (
            $initial !== null
            && !str_starts_with(
                $value,
                $initial,
            )
        ) {
            return false;
        }

        $pos = $initial !== null
            ? strlen($initial)
            : 0;

        foreach ($any as $substr) {
            $found = strpos(
                $value,
                $substr,
                $pos,
            );

            if ($found === false) {
                return false;
            }

            $pos = $found + strlen($substr);
        }

        if ($final === null) {
            return true;
        }

        $finalStart = strlen($value) - strlen($final);

        return $finalStart >= $pos
            && str_ends_with(
                $value,
                $final,
            );
    }
}
