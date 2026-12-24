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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Section;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use FreeDSx\Ldap\Server\Config\Stored\ReplicationSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextBuilder;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\ServerOptions;

use function max;
use function round;

/**
 * Replication settings held in their own cn=shared entry, each absent one taking its default.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ReplicationSection implements ConfigSectionInterface
{
    private const OBJECT_CLASS = 'freeDSxReplication';

    private const CONFIDENTIALITY = 'freeDSxReplicationConfidentiality';

    private const POLL_INTERVAL = 'freeDSxReplicationPollInterval';

    private const FORWARD_INTERVAL = 'freeDSxReplicationForwardInterval';

    private const RETENTION_RECORDS = 'freeDSxReplicationRetentionRecords';

    private const RETENTION_AGE = 'freeDSxReplicationRetentionAge';

    private const MILLISECONDS = 1000;

    /**
     * Held once, since every modify the server handles is compared against it.
     */
    private Dn $dn;

    public function __construct()
    {
        $this->dn = ConfigDn::Replication->dn();
    }

    public function dn(): Dn
    {
        return $this->dn;
    }

    public function settings(): array
    {
        return [
            self::CONFIDENTIALITY,
            self::POLL_INTERVAL,
            self::FORWARD_INTERVAL,
            self::RETENTION_RECORDS,
            self::RETENTION_AGE,
        ];
    }

    public function seed(ServerOptions $options): Entry
    {
        return $this->entryOf(ServedSettings::ofOptions($options));
    }

    public function entryOf(ServedSettings $settings): Entry
    {
        $replication = $settings->replication;
        $retention = $replication->getRetention();

        return Entry::fromArray(
            ConfigDn::Replication->value,
            [
                'objectClass' => [
                    ObjectClassOid::NAME_TOP,
                    ConfigContextBuilder::OBJECT_CLASS,
                    self::OBJECT_CLASS,
                ],
                'cn' => ['replication'],
                self::CONFIDENTIALITY => [SettingValues::fromBoolean($replication->isRequireConfidentiality())],
                self::POLL_INTERVAL => [(string) self::milliseconds($replication->getPollInterval())],
                self::FORWARD_INTERVAL => [(string) self::milliseconds($replication->getForwardInterval())],
                self::RETENTION_RECORDS => [(string) ($retention->maxRecords ?? 0)],
                self::RETENTION_AGE => [(string) ($retention->maxAgeSeconds ?? 0)],
            ],
        );
    }

    /**
     * @throws InvalidArgumentException when the entry holds a value the section does not accept
     */
    public function assertValid(Entry $entry): void
    {
        $this->settingsOf($entry);
    }

    public function storedOver(
        ServedSettings $settings,
        Entry $entry,
    ): ServedSettings {
        return $settings->with(replication: $this->settingsOf($entry));
    }

    /**
     * @throws InvalidArgumentException when the entry holds a value the section does not accept
     */
    public function settingsOf(Entry $entry): ReplicationSettings
    {
        $values = new SettingValues($entry);
        $defaults = new ReplicationSettings();
        $pollInterval = $values->positiveInteger(self::POLL_INTERVAL);
        $forwardInterval = $values->positiveInteger(self::FORWARD_INTERVAL);

        return new ReplicationSettings(
            requireConfidentiality: $values->boolean(self::CONFIDENTIALITY)
                ?? $defaults->isRequireConfidentiality(),
            pollInterval: $pollInterval === null
                ? $defaults->getPollInterval()
                : $pollInterval / self::MILLISECONDS,
            forwardInterval: $forwardInterval === null
                ? $defaults->getForwardInterval()
                : $forwardInterval / self::MILLISECONDS,
            retention: new RetentionPolicy(
                self::limit($values->nonNegativeInteger(self::RETENTION_RECORDS)),
                self::limit($values->nonNegativeInteger(self::RETENTION_AGE)),
            ),
        );
    }

    /**
     * An interval in whole milliseconds, never below one.
     */
    private static function milliseconds(float $seconds): int
    {
        return max(
            1,
            (int) round($seconds * self::MILLISECONDS),
        );
    }

    /**
     * A stored limit, where zero means none.
     */
    private static function limit(?int $value): ?int
    {
        return $value === null || $value === 0
            ? null
            : $value;
    }
}
