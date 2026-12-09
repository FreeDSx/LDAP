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
 * Where a spawned SQLite server keeps its temporary tables and indices.
 */
enum SqliteTempStore: string
{
    case Default = 'default';

    case File = 'file';
}
