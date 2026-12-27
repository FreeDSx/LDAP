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
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\SharedSyncState;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class SharedSyncStateTest extends TestCase
{
    use ServerContainerTrait;

    private ReadEntryInterface $reader;

    private SharedSyncState $subject;

    protected function setUp(): void
    {
        $this->reader = $this->fromContainer(ReadEntryInterface::class);
        $this->subject = new SharedSyncState(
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

    public function test_clearing_before_anything_is_written_stores_nothing(): void
    {
        $this->subject->clear();
        $this->subject->markPartial();
        $this->subject->forget();

        self::assertNull($this->reader->find(ConfigDn::Sync->dn()->normalize()));
    }

    public function test_the_copy_is_complete_only_between_being_marked_complete_and_partial(): void
    {
        $before = $this->subject->isComplete();
        $this->subject->markComplete();
        $marked = $this->subject->isComplete();
        $this->subject->markPartial();

        self::assertSame(
            [
                false,
                true,
                false,
            ],
            [
                $before,
                $marked,
                $this->subject->isComplete(),
            ],
        );
    }

    public function test_marking_the_copy_partial_keeps_the_cookie(): void
    {
        $this->subject->write('cookie-123');
        $this->subject->markComplete();
        $this->subject->markPartial();

        self::assertSame(
            'cookie-123',
            $this->subject->read(),
        );
    }

    public function test_changing_the_cookie_keeps_the_copy_complete(): void
    {
        $this->subject->markComplete();
        $this->subject->write('cookie-123');
        $this->subject->clear();

        self::assertTrue($this->subject->isComplete());
    }

    public function test_forgetting_drops_the_cookie_and_the_completeness(): void
    {
        $this->subject->write('cookie-123');
        $this->subject->markComplete();

        $this->subject->forget();

        self::assertSame(
            [
                null,
                false,
            ],
            [
                $this->subject->read(),
                $this->subject->isComplete(),
            ],
        );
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
                    SharedSyncState::OBJECT_CLASS,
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
