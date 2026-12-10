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

namespace Tests\Performance\FreeDSx\Ldap\Workload\Operation;

/**
 * What an op returns or needs from the seeded directory.
 */
enum OperationFlag
{
    /**
     * The op's whole purpose is to return entries.
     */
    case ReturnsEntries;

    /**
     * The op needs a seeded group to work against.
     */
    case NeedsGroups;

    /**
     * The op binds as a seeded person, needing the passwords only the person profile seeds.
     */
    case BindsAsPerson;
}
