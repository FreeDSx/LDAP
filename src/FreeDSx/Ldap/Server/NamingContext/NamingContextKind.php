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

namespace FreeDSx\Ldap\Server\NamingContext;

/**
 * Distinguishes a naming context holding user data from one the server owns for its own state.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum NamingContextKind
{
    case UserData;

    case ServerConfig;

    case ServerShared;

    /**
     * Whether the server owns the context and reserves it against ordinary client writes.
     */
    public function isServerInternal(): bool
    {
        return match ($this) {
            self::UserData => false,
            self::ServerConfig,
            self::ServerShared => true,
        };
    }
}
