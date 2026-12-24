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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Settings;

use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Config\Replication\ReplicationSettings;
use FreeDSx\Ldap\Server\Config\Replication\ReplicationSettingsSourceInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ReplicationSection;
use Throwable;

/**
 * Reads the stored replication settings on every call, keeping the last good ones while none can be read.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class StoredReplicationSettings implements ReplicationSettingsSourceInterface
{
    /**
     * @param ReplicationSettings $settings The settings served until a stored entry is read.
     */
    public function __construct(
        private readonly ReadEntryInterface $storage,
        private readonly ReplicationSection $section,
        private ReplicationSettings $settings,
    ) {}

    public function current(): ReplicationSettings
    {
        // A task outliving a storage outage or a bad value carries on with what it last read, rather than stopping.
        try {
            $entry = $this->storage->find($this->section->dn()->normalize());

            return $entry === null
                ? $this->settings
                : $this->settings = $this->section->settingsOf($entry);
        } catch (Throwable) {
            return $this->settings;
        }
    }
}
