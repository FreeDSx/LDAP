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

namespace FreeDSx\Ldap\Server\ServerRunner\Worker;

/**
 * Why a server can run only one worker.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum SingleWorkerReason
{
    case StorageNotShareable;

    /**
     * PHP is missing something it needs to start them.
     */
    case ProcessesUnavailable;

    /**
     * Settings hold objects of the user's own that were set outside a setup file.
     */
    case ObjectsNotShareable;
}
