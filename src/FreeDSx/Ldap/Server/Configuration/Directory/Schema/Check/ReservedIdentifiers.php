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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check;

use function str_starts_with;
use function strtolower;

/**
 * The names and OIDs that only the server may define.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ReservedIdentifiers
{
    private const NAME_PREFIX = 'freedsx';

    private const ARC = '1.3.6.1.4.1.66207';

    public static function contain(string $identifier): bool
    {
        $isReservedName = str_starts_with(
            strtolower($identifier),
            self::NAME_PREFIX,
        );

        return $isReservedName
            || $identifier === self::ARC
            || str_starts_with(
                $identifier,
                self::ARC . '.',
            );
    }
}
