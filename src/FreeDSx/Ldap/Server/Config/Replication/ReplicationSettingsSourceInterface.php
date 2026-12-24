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

namespace FreeDSx\Ldap\Server\Config\Replication;

use FreeDSx\Ldap\Server\Config\Stored\ReplicationSettings;

/**
 * Answers the replication settings in force now, for a task that outlives a reload.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface ReplicationSettingsSourceInterface
{
    public function current(): ReplicationSettings;
}
