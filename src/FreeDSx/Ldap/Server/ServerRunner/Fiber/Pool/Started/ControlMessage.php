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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Started;

/**
 * What a pool and a process it started tell each other, one byte each.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum ControlMessage: string
{
    /**
     * From the process, once it has opened all that the pool shared with it.
     */
    case Opened = 'o';

    /**
     * From the pool, to catch up with its newest reload.
     */
    case Reload = 'r';

    /**
     * From the pool, to finish its work and end.
     */
    case Stop = 's';
}
