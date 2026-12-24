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
 * Why a client's connection was closed for taking too long.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum ClientTimedOutReason: string
{
    /**
     * The client sent nothing for longer than the idle timeout.
     */
    case Idle = 'idle';

    /**
     * A request began to arrive but did not finish in time.
     */
    case Read = 'read';

    /**
     * The client stopped reading what it was sent.
     */
    case Write = 'write';
}
