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
 * What a query worker answers an operation with.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum Reply: int
{
    /**
     * Some of the rows, always followed by another reply.
     */
    case Rows = 1;

    case Done = 2;

    case Failed = 3;
}
