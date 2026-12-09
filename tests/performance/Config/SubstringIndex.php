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

namespace Tests\Performance\FreeDSx\Ldap\Config;

/**
 * The substring index a spawned PDO server maintains.
 */
enum SubstringIndex: string
{
    case Auto = 'auto';

    case Trigram = 'trigram';

    case None = 'none';
}
