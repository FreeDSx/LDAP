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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message;

/**
 * What the server asks of a query worker.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum Operation: int
{
    /**
     * Sets what the next connection is opened with, and is not answered.
     */
    case Configure = 1;

    /**
     * Closes the connection until the next statement needs one, and is not answered.
     */
    case Disconnect = 2;

    case Query = 3;

    /**
     * Runs a statement that takes no parameters and returns no rows.
     */
    case Command = 4;

    case Begin = 5;

    case Commit = 6;

    case RollBack = 7;
}
