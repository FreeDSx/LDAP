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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared;

/**
 * What each process of a pool counts for the others to read, by its position in the process's row.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum Counter: int
{
    case HeldConnections = 0;

    case RequestedReload = 1;

    case BegunReload = 2;

    case AppliedReload = 3;

    case StartedWithReload = 4;

    case AskedReload = 5;
}
