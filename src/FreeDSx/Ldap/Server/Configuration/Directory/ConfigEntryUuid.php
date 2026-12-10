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

namespace FreeDSx\Ldap\Server\Configuration\Directory;

/**
 * The fixed entryUUID of each cn=config entry, keeping its identity across restarts and never shared by another.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum ConfigEntryUuid: string
{
    case Config = 'f5ddc0f1-0000-4000-8000-000000000001';
    case Server = 'f5ddc0f1-0000-4000-8000-000000000002';
    case SearchLimits = 'f5ddc0f1-0000-4000-8000-000000000003';
    case Auth = 'f5ddc0f1-0000-4000-8000-000000000004';
    case Password = 'f5ddc0f1-0000-4000-8000-000000000005';
}
