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

namespace Tests\Support\FreeDSx\Ldap\Server\Configuration;

use FreeDSx\Ldap\Server\Config\Replication\ReplicationSettings;
use FreeDSx\Ldap\Server\Config\Replication\ReplicationSettingsSourceInterface;

/**
 * Answers whatever replication settings a test last gave it.
 */
final class FixedReplicationSettings implements ReplicationSettingsSourceInterface
{
    public function __construct(public ReplicationSettings $settings = new ReplicationSettings()) {}

    public function current(): ReplicationSettings
    {
        return $this->settings;
    }
}
