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
 * Whether a long-lived background task is running.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum TaskState: string
{
    case Running = 'running';

    /**
     * The task ended before shutdown, or could not be started.
     */
    case Failed = 'failed';

    case Stopped = 'stopped';
}
