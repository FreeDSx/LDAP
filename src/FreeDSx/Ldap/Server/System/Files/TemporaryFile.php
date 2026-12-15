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

namespace FreeDSx\Ldap\Server\System\Files;

use function bin2hex;
use function chmod;
use function fclose;
use function fopen;
use function random_bytes;
use function rtrim;
use function sprintf;
use function substr;

/**
 * A file created exclusively under a random name, which no other process can plant first or take once it is removed.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class TemporaryFile
{
    private const NAME_BYTES = 8;

    /**
     * Cut where tempnam cuts it, keeping the name within file name limits however long the prefix is.
     */
    private const PREFIX_BYTES = 63;

    /**
     * The path of a new, empty file in the directory, created readable only by its owner where the system supports it.
     *
     * @throws FileException
     */
    public static function createIn(
        string $directory,
        string $prefix,
    ): string {
        $path = self::randomPathIn(
            $directory,
            $prefix,
        );
        $handle = @fopen(
            $path,
            'x',
        );

        if ($handle === false) {
            throw new FileException(sprintf(
                'Unable to create a temporary file in "%s".',
                $directory,
            ));
        }
        fclose($handle);
        @chmod(
            $path,
            0600,
        );

        return $path;
    }

    private static function randomPathIn(
        string $directory,
        string $prefix,
    ): string {
        // Trimmed first, as a doubled separator names a network share on Windows when the directory is a drive's root.
        $parent = rtrim(
            $directory,
            '/' . DIRECTORY_SEPARATOR,
        );
        $name = substr(
            $prefix,
            0,
            self::PREFIX_BYTES,
        ) . bin2hex(random_bytes(self::NAME_BYTES));

        return $parent . DIRECTORY_SEPARATOR . $name;
    }
}
