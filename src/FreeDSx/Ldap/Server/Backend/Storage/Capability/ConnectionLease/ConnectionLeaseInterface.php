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

namespace FreeDSx\Ldap\Server\Backend\Storage\Capability\ConnectionLease;

/**
 * Lets a client that waits leave its storage connection to the others.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface ConnectionLeaseInterface
{
    /**
     * Gives up the connection until the storage is next used, along with any transaction still open.
     */
    public function release(): void;
}
