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

namespace FreeDSx\Ldap\Sync\Consumer\Checkpoint;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextBuilder;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Utility\Uuid;

/**
 * Keeps the cookie in the same storage as the content it describes, to be kept or lost together with it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class StoredReplicationCheckpoint implements ReplicationCheckpointInterface
{
    public const OBJECT_CLASS = 'freeDSxSyncState';

    public const COOKIE = 'freeDSxSyncCookie';

    public function __construct(
        private ReadEntryInterface $reader,
        private WriteEntryInterface $writer,
    ) {}

    public function read(): ?string
    {
        return $this->stored()
            ?->get(self::COOKIE)
            ?->firstValue();
    }

    public function write(string $cookie): void
    {
        $this->writer->store(($this->stored() ?? self::created())->set(
            self::COOKIE,
            $cookie,
        ));
    }

    public function clear(): void
    {
        $stored = $this->stored();

        if ($stored === null || !$stored->has(self::COOKIE)) {
            return;
        }

        $this->writer->store($stored->reset(self::COOKIE));
    }

    private function stored(): ?Entry
    {
        return $this->reader->find(
            ConfigDn::Sync->dn()->normalize(),
            EntryProjection::unbounded(),
        );
    }

    private static function created(): Entry
    {
        return Entry::fromArray(
            ConfigDn::Sync->value,
            [
                'objectClass' => [
                    ObjectClassOid::NAME_TOP,
                    ConfigContextBuilder::OBJECT_CLASS,
                    self::OBJECT_CLASS,
                ],
                'cn' => [ConfigDn::Sync->dn()->getRdn()->getValue()],
                AttributeTypeOid::NAME_ENTRY_UUID => [Uuid::v4()],
            ],
        );
    }
}
