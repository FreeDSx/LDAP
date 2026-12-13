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
 * A change in the server's lifecycle.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum ServerTransition: string
{
    case Started = 'started';

    /**
     * The server applied a configuration reload.
     */
    case Reloaded = 'reloaded';
}
