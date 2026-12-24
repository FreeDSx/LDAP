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

namespace FreeDSx\Ldap\Server\Logging;

/**
 * Why the server refused to start.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum StartRefusedReason: string
{
    case Configuration = 'configuration';

    case SocketNotWriteable = 'socket_not_writeable';

    case SocketNotRemovable = 'socket_not_removable';
}
