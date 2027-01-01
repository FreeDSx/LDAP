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

namespace FreeDSx\Ldap\Sync\Consumer\Readiness;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Utility\Uuid;

/**
 * The scope and schema a replica's data sync last completed a refresh under, kept in an entry of its own configuration.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class DataSyncMarker
{
    public const OBJECT_CLASS = 'freeDSxDataSyncState';

    public const BASE = 'freeDSxDataSyncBase';

    public const FILTER = 'freeDSxDataSyncFilter';

    public const SCHEMA = 'freeDSxDataSyncSchema';

    public function __construct(
        private readonly ReadEntryInterface $reader,
        private readonly WriteEntryInterface $writer,
    ) {}

    public function read(): ?DataSyncScope
    {
        $stored = $this->stored();
        $base = $stored?->get(self::BASE)?->firstValue();
        $filter = $stored?->get(self::FILTER)?->firstValue();

        if ($base === null || $filter === null) {
            return null;
        }

        return new DataSyncScope(
            new Dn($base),
            $filter,
        );
    }

    public function write(DataSyncScope $scope): void
    {
        $entry = ($this->stored() ?? self::created())
            ->set(
                self::BASE,
                $scope->base->toString(),
            )
            ->set(
                self::FILTER,
                $scope->filter,
            );

        $this->writer->store($entry);
    }

    /**
     * @return ?string The fingerprint of the schema, or null when no refresh has completed since another was used.
     */
    public function schema(): ?string
    {
        return $this->stored()
            ?->get(self::SCHEMA)
            ?->firstValue();
    }

    /**
     * Records the schema beside a scope that is already there.
     */
    public function writeSchema(string $fingerprint): void
    {
        $stored = $this->stored();

        if ($stored !== null) {
            $this->writer->store($stored->set(
                self::SCHEMA,
                $fingerprint,
            ));
        }
    }

    public function forgetSchema(): void
    {
        $stored = $this->stored();

        if ($stored?->has(self::SCHEMA) === true) {
            $this->writer->store($stored->reset(self::SCHEMA));
        }
    }

    public function clear(): void
    {
        $dn = ConfigDn::DataSync->dn()->normalize();

        if ($this->reader->exists($dn)) {
            $this->writer->remove($dn);
        }
    }

    private function stored(): ?Entry
    {
        return $this->reader->find(ConfigDn::DataSync->dn()->normalize());
    }

    private static function created(): Entry
    {
        return Entry::fromArray(
            ConfigDn::DataSync->value,
            [
                'objectClass' => [
                    ObjectClassOid::NAME_TOP,
                    ObjectClassOid::NAME_FREEDSX_SERVER_CONFIG,
                    self::OBJECT_CLASS,
                ],
                'cn' => [ConfigDn::DataSync->dn()->getRdn()->getValue()],
                AttributeTypeOid::NAME_ENTRY_UUID => [Uuid::v4()],
            ],
        );
    }
}
