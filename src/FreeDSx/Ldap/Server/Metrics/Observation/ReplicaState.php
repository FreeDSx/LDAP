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
 * Where a replica's sync with its primary stands.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum ReplicaState: string
{
    case Connecting = 'connecting';

    case Refreshing = 'refreshing';

    case Persisting = 'persisting';

    case Retrying = 'retrying';

    case Stopped = 'stopped';
}
