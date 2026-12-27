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
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SettingValues;
use FreeDSx\Ldap\Server\Utility\Uuid;

/**
 * Keeps the cookie, and whether the copy is complete, in the same storage as the shared configuration they describe.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SharedSyncState implements ReplicationCheckpointInterface
{
    public const OBJECT_CLASS = 'freeDSxSyncState';

    public const COOKIE = 'freeDSxSyncCookie';

    public const COMPLETE = 'freeDSxSyncComplete';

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
        $this->set(
            self::COOKIE,
            $cookie,
        );
    }

    public function clear(): void
    {
        $this->reset(self::COOKIE);
    }

    /**
     * Whether the last refresh to change the copy completed.
     *
     * @phpstan-impure
     */
    public function isComplete(): bool
    {
        return $this->stored()?->has(self::COMPLETE) === true;
    }

    public function markComplete(): void
    {
        $this->set(
            self::COMPLETE,
            SettingValues::fromBoolean(true),
        );
    }

    public function markPartial(): void
    {
        $this->reset(self::COMPLETE);
    }

    /**
     * Drops the cookie too because resuming from it would keep local changes.
     */
    public function forget(): void
    {
        $dn = ConfigDn::Sync->dn()->normalize();

        if ($this->reader->exists($dn)) {
            $this->writer->remove($dn);
        }
    }

    private function set(
        string $attribute,
        string $value,
    ): void {
        $this->writer->store(($this->stored() ?? self::created())->set(
            $attribute,
            $value,
        ));
    }

    private function reset(string $attribute): void
    {
        $stored = $this->stored();

        if ($stored === null || !$stored->has($attribute)) {
            return;
        }

        $this->writer->store($stored->reset($attribute));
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
                    ObjectClassOid::NAME_FREEDSX_SERVER_CONFIG,
                    self::OBJECT_CLASS,
                ],
                'cn' => [ConfigDn::Sync->dn()->getRdn()->getValue()],
                AttributeTypeOid::NAME_ENTRY_UUID => [Uuid::v4()],
            ],
        );
    }
}
