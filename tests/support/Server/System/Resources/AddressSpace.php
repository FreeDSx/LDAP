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

namespace Tests\Support\FreeDSx\Ldap\Server\System\Resources;

use RuntimeException;

use function file_get_contents;
use function is_int;
use function posix_getrlimit;
use function posix_setrlimit;
use function preg_match;

/**
 * Takes the memory away from this process that it does not use yet, on Linux only.
 */
final class AddressSpace
{
    public static function leaveOnly(int $bytes): void
    {
        self::limitTo(self::used() + $bytes);
    }

    public static function giveBack(): void
    {
        self::limitTo(self::allowed());
    }

    private static function limitTo(int $bytes): void
    {
        $isLimited = posix_setrlimit(
            POSIX_RLIMIT_AS,
            $bytes,
            self::allowed(),
        );
        if (!$isLimited) {
            throw new RuntimeException('The address space of this process cannot be limited.');
        }
    }

    /**
     * The limit that only a privileged process can raise.
     */
    private static function allowed(): int
    {
        $limits = posix_getrlimit(POSIX_RLIMIT_AS);
        $hard = $limits[1] ?? null;

        return is_int($hard)
            ? $hard
            : POSIX_RLIMIT_INFINITY;
    }

    private static function used(): int
    {
        $isFound = preg_match(
            '/^VmSize:\s+(\d+) kB/m',
            (string) file_get_contents('/proc/self/status'),
            $matches,
        );
        if ($isFound !== 1) {
            throw new RuntimeException('The address space of this process is only known on Linux.');
        }

        return (int) $matches[1] * 1024;
    }
}
