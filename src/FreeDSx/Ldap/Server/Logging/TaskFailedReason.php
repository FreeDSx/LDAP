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
 * Why a background task failed.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum TaskFailedReason: string
{
    /**
     * The task threw an error.
     */
    case Error = 'error';

    /**
     * The task could not be started.
     */
    case NotStarted = 'not_started';

    /**
     * The task ended before shutdown without an error it could report.
     */
    case Exited = 'exited';

    /**
     * The process running the task was ended by a signal.
     */
    case Killed = 'killed';
}
