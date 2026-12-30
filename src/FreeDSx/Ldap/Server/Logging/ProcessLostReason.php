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
 * Why a process of the server has to be replaced.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum ProcessLostReason: string
{
    /**
     * The process ended with an error it could report.
     */
    case Error = 'error';

    /**
     * The process could not be started.
     */
    case NotStarted = 'not_started';

    /**
     * PHP ended the process, such as for reaching its memory limit.
     */
    case Exited = 'exited';

    /**
     * The process was ended by a signal, such as for a crash or the system running out of memory.
     */
    case Killed = 'killed';
}
