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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Consumer;

use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ReplicaId;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\PrimaryPosition;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ReplicaPasswordStateStoreInterface;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\InMemoryReplicationCheckpoint;
use FreeDSx\Ldap\Sync\Consumer\PasswordStateSettlingCheckpoint;
use FreeDSx\Ldap\Sync\Provider\Cookie\SyncCookie;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class PasswordStateSettlingCheckpointTest extends TestCase
{
    private InMemoryReplicationCheckpoint $checkpoint;

    private ReplicaPasswordStateStoreInterface&MockObject $store;

    private PasswordStateSettlingCheckpoint $subject;

    protected function setUp(): void
    {
        $this->checkpoint = new InMemoryReplicationCheckpoint();
        $this->store = $this->createMock(ReplicaPasswordStateStoreInterface::class);
        $this->subject = new PasswordStateSettlingCheckpoint(
            $this->checkpoint,
            $this->store,
        );
    }

    public function test_the_position_a_cookie_stands_at_is_recorded_before_the_cookie_is_kept(): void
    {
        $cookie = self::cookieAt(12);
        $this->store
            ->expects(self::once())
            ->method('recordSyncedThrough')
            ->willReturnCallback(function (PrimaryPosition $position): void {
                self::assertEquals(
                    new PrimaryPosition(
                        'primary',
                        'generation',
                        12,
                    ),
                    $position,
                );
                self::assertNull($this->checkpoint->read());
            });

        $this->subject->write($cookie);

        self::assertSame(
            $cookie,
            $this->checkpoint->read(),
        );
    }

    public function test_a_position_that_cannot_be_recorded_still_lets_the_cookie_be_kept(): void
    {
        $cookie = self::cookieAt(12);
        $this->store
            ->method('recordSyncedThrough')
            ->willThrowException(new StorageIoException('The database went away.'));

        $this->subject->write($cookie);

        self::assertSame(
            $cookie,
            $this->checkpoint->read(),
        );
    }

    public function test_a_cookie_naming_no_position_is_kept_without_recording_one(): void
    {
        $this->store
            ->expects(self::never())
            ->method('recordSyncedThrough');

        $this->subject->write('not a cookie');

        self::assertSame(
            'not a cookie',
            $this->checkpoint->read(),
        );
    }

    public function test_it_reads_the_cookie_it_wraps(): void
    {
        $this->checkpoint->write(self::cookieAt(3));

        self::assertSame(
            self::cookieAt(3),
            $this->subject->read(),
        );
    }

    public function test_clearing_the_cookie_leaves_the_recorded_position_alone(): void
    {
        $this->checkpoint->write(self::cookieAt(3));
        $this->store
            ->expects(self::never())
            ->method(self::anything());

        $this->subject->clear();

        self::assertNull($this->checkpoint->read());
    }

    private static function cookieAt(int $seq): string
    {
        return (new SyncCookie(
            new ReplicaId('primary'),
            $seq,
            'content',
            'generation',
        ))->encode();
    }
}
