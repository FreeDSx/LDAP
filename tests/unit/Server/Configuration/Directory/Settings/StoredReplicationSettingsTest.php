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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Settings;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Config\Stored\ReplicationSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ReplicationSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\StoredReplicationSettings;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class StoredReplicationSettingsTest extends TestCase
{
    private const DN = ConfigDn::Replication->value;

    private InMemoryStorage $storage;

    private StoredReplicationSettings $subject;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
        $this->subject = new StoredReplicationSettings(
            $this->storage,
            new ReplicationSection(),
            new ReplicationSettings(forwardInterval: 0.5),
        );
    }

    public function test_the_last_good_settings_are_kept_while_the_storage_cannot_be_read(): void
    {
        $storage = $this->createMock(ReadEntryInterface::class);
        $storage->method('find')
            ->willThrowException(new RuntimeException('the database went away'));
        $subject = new StoredReplicationSettings(
            $storage,
            new ReplicationSection(),
            new ReplicationSettings(forwardInterval: 0.5),
        );

        self::assertSame(
            0.5,
            $subject->current()->getForwardInterval(),
        );
    }

    public function test_the_given_settings_are_served_while_nothing_is_stored(): void
    {
        self::assertSame(
            0.5,
            $this->subject->current()->getForwardInterval(),
        );
    }

    public function test_the_stored_settings_are_read_on_every_call(): void
    {
        $this->store('2000');
        $first = $this->subject->current()->getForwardInterval();
        $this->store('3000');

        self::assertSame(
            [
                2.0,
                3.0,
            ],
            [
                $first,
                $this->subject->current()->getForwardInterval(),
            ],
        );
    }

    public function test_the_last_good_settings_are_kept_while_the_stored_entry_holds_an_invalid_value(): void
    {
        $this->store('2000');
        $this->subject->current();
        $this->store('soon');

        self::assertSame(
            2.0,
            $this->subject->current()->getForwardInterval(),
        );
    }

    private function store(string $forwardInterval): void
    {
        $this->storage->store(Entry::fromArray(
            self::DN,
            [
                'objectClass' => ['top', 'freeDSxServerConfig', 'freeDSxReplication'],
                'cn' => ['replication'],
                'entryUUID' => ['f81d4fae-7dec-11d0-a765-00a0c91e6bf6'],
                'freeDSxReplicationForwardInterval' => [$forwardInterval],
            ],
        ));
    }
}
