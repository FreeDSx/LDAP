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

namespace FreeDSx\Ldap\Server\Metrics\Observation;

/**
 * Which of a replica's syncs a state describes: its directory data or the shared configuration.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum ReplicaSession: string
{
    case Data = 'data';

    case Shared = 'shared';
}
