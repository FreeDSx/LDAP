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

namespace Tests\Support\FreeDSx\Ldap;

use LogicException;

use function debug_zval_dump;
use function ob_get_clean;
use function ob_start;
use function preg_match;

/**
 * The references PHP counts to a string, read from its dump since no function returns the count.
 */
final class StringReferences
{
    public static function countOf(string $value): int
    {
        ob_start();
        debug_zval_dump($value);
        $dump = (string) ob_get_clean();

        if (preg_match('/refcount\((\d+)\)/', $dump, $matches) !== 1) {
            throw new LogicException('An interned string has no reference count; build it at run time.');
        }

        return (int) $matches[1];
    }
}
