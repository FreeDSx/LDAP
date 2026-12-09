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

use function ltrim;
use function preg_match;
use function strcmp;
use function strlen;

/**
 * Shared arbitrary-precision integer canonicalization and ordering.
 */
trait CanonicalIntegerTrait
{
    /**
     * An integer reduced to one spelling, or null when the value is not one.
     */
    private static function canonical(string $value): ?string
    {
        $matches = preg_match(
            '/^[+-]?\d+$/D',
            $value,
        );

        if ($matches !== 1) {
            return null;
        }

        $isNegative = $value[0] === '-';
        $unsigned = ltrim(
            $value,
            '+-',
        );
        $digits = ltrim(
            $unsigned,
            '0',
        );

        if ($digits === '') {
            return '0';
        }

        return ($isNegative ? '-' : '') . $digits;
    }

    /**
     * Orders two canonical integers by sign, then by magnitude.
     */
    private static function compareCanonical(
        string $a,
        string $b,
    ): int {
        $aNegative = $a[0] === '-';
        $bNegative = $b[0] === '-';

        if ($aNegative !== $bNegative) {
            return $aNegative ? -1 : 1;
        }

        $magnitude = strlen($a) <=> strlen($b)
            ?: strcmp(
                $a,
                $b,
            );

        return $aNegative ? -$magnitude : $magnitude;
    }
}
