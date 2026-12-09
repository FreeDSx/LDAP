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

use FreeDSx\Ldap\Schema\Validation\Syntax\IntegerSyntaxValidator;

use function filter_var;

use const FILTER_VALIDATE_INT;

/**
 * Shared 64-bit integer parsing for bitwise matching rules.
 */
trait BitMaskTrait
{
    /**
     * The value as an integer, or null when it is not one or lies outside the 64-bit range.
     */
    private function integerOf(
        IntegerSyntaxValidator $integers,
        string $value,
    ): ?int {
        if (!$integers->isValid($value)) {
            return null;
        }

        $integer = filter_var(
            $value,
            FILTER_VALIDATE_INT,
        );

        return $integer === false
            ? null
            : $integer;
    }
}
