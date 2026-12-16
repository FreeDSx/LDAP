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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy\Replica;

use FreeDSx\Ldap\Server\PasswordPolicy\Decision\OperationalChanges;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\PrimaryPosition;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ReplicaPasswordState;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ReplicaPasswordStateStoreInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\SerializingReplicaPasswordStateStore;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Backend\Storage\RecordingWriterQueue;

final class SerializingReplicaPasswordStateStoreTest extends TestCase
{
    private const UUID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

    private ReplicaPasswordStateStoreInterface&MockObject $store;

    private RecordingWriterQueue $queue;

    private SerializingReplicaPasswordStateStore $subject;

    protected function setUp(): void
    {
        $this->store = $this->createMock(ReplicaPasswordStateStoreInterface::class);
        $this->queue = new RecordingWriterQueue();

        $this->subject = new SerializingReplicaPasswordStateStore(
            $this->store,
            $this->queue,
        );
    }

    public function test_load_reads_directly_without_the_queue(): void
    {
        $state = ReplicaPasswordState::empty();
        $this->store
            ->method('load')
            ->willReturn($state);

        self::assertSame(
            $state,
            $this->subject->load(self::UUID),
        );
        self::assertSame(
            0,
            $this->queue->runs,
        );
    }

    public function test_list_unforwarded_reads_directly_without_the_queue(): void
    {
        $this->store
            ->method('listUnforwarded')
            ->with(25)
            ->willReturn([]);

        self::assertSame(
            [],
            $this->subject->listUnforwarded(25),
        );
        self::assertSame(
            0,
            $this->queue->runs,
        );
    }

    public function test_atomic_mutate_runs_through_the_queue(): void
    {
        $merge = static fn(ReplicaPasswordState $state): OperationalChanges => OperationalChanges::none();
        $this->store
            ->expects(self::once())
            ->method('atomicMutate')
            ->with(
                self::UUID,
                null,
                $merge,
            );

        $this->subject->atomicMutate(
            self::UUID,
            null,
            $merge,
        );

        self::assertSame(
            1,
            $this->queue->runs,
        );
    }

    public function test_atomic_mutate_answers_whether_the_store_ran_the_merge(): void
    {
        $this->store
            ->method('atomicMutate')
            ->willReturn(false);

        self::assertFalse($this->subject->atomicMutate(
            self::UUID,
            null,
            static fn(): OperationalChanges => OperationalChanges::none(),
        ));
    }

    public function test_atomic_mutate_on_the_writer_answers_whether_the_store_ran_the_merge(): void
    {
        $this->store
            ->method('atomicMutate')
            ->willReturn(true);

        self::assertTrue($this->queue->run(fn(): bool => $this->subject->atomicMutate(
            self::UUID,
            null,
            static fn(): OperationalChanges => OperationalChanges::none(),
        )));
        self::assertSame(
            1,
            $this->queue->runs,
        );
    }

    public function test_mark_forwarded_runs_through_the_queue(): void
    {
        $acknowledged = new PrimaryPosition(
            'primary',
            'generation',
            5,
        );
        $this->store
            ->expects(self::once())
            ->method('markForwarded')
            ->with(
                self::UUID,
                7,
                $acknowledged,
            );

        $this->subject->markForwarded(
            self::UUID,
            7,
            $acknowledged,
        );

        self::assertSame(
            1,
            $this->queue->runs,
        );
    }

    public function test_recording_how_far_the_sync_reached_runs_through_the_queue(): void
    {
        $position = new PrimaryPosition(
            'primary',
            'generation',
            5,
        );
        $this->store
            ->expects(self::once())
            ->method('recordSyncedThrough')
            ->with($position);

        $this->subject->recordSyncedThrough($position);

        self::assertSame(
            1,
            $this->queue->runs,
        );
    }

    public function test_discard_if_superseded_runs_through_the_queue(): void
    {
        $authoritative = new UserPasswordState();
        $this->store
            ->expects(self::once())
            ->method('discardIfSuperseded')
            ->with(
                self::UUID,
                $authoritative,
            );

        $this->subject->discardIfSuperseded(
            self::UUID,
            $authoritative,
        );

        self::assertSame(
            1,
            $this->queue->runs,
        );
    }
}
