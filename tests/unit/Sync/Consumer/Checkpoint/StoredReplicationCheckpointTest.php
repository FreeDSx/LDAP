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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Consumer\Checkpoint;

use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\StoredReplicationCheckpoint;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class StoredReplicationCheckpointTest extends TestCase
{
    use ServerContainerTrait;

    private ReadEntryInterface $reader;

    private StoredReplicationCheckpoint $subject;

    protected function setUp(): void
    {
        $this->reader = $this->fromContainer(ReadEntryInterface::class);
        $this->subject = new StoredReplicationCheckpoint(
            $this->reader,
            $this->fromContainer(WriteEntryInterface::class),
        );
    }

    public function test_read_returns_null_before_anything_is_written(): void
    {
        self::assertNull($this->subject->read());
    }

    public function test_write_then_read_round_trips_the_cookie(): void
    {
        $this->subject->write('cookie-123');

        self::assertSame(
            'cookie-123',
            $this->subject->read(),
        );
    }

    public function test_a_later_write_replaces_the_cookie(): void
    {
        $this->subject->write('cookie-123');
        $this->subject->write('cookie-456');

        self::assertSame(
            'cookie-456',
            $this->subject->read(),
        );
    }

    public function test_clear_forgets_the_cookie(): void
    {
        $this->subject->write('cookie-123');

        $this->subject->clear();

        self::assertNull($this->subject->read());
    }

    public function test_clear_before_anything_is_written_stores_nothing(): void
    {
        $this->subject->clear();

        self::assertNull($this->reader->find(ConfigDn::Sync->dn()->normalize()));
    }

    public function test_the_cookie_is_kept_on_a_sync_state_entry_with_its_own_uuid(): void
    {
        $this->subject->write('cookie-123');

        $stored = $this->reader->find(ConfigDn::Sync->dn()->normalize());

        self::assertSame(
            [
                [
                    'top',
                    'freeDSxServerConfig',
                    StoredReplicationCheckpoint::OBJECT_CLASS,
                ],
                true,
            ],
            [
                $stored?->get('objectClass')?->getValues(),
                $stored?->getUuid() !== null,
            ],
        );
    }
}
