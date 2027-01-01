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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Consumer\Readiness;

use Closure;
use FreeDSx\Ldap\Exception\UnresolvedReplicaMovesException;
use FreeDSx\Ldap\Sync\Consumer\ChangeApplierInterface;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncCompletionApplier;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncReadiness;
use FreeDSx\Ldap\Sync\Consumer\Schema\DataSyncSchema;
use FreeDSx\Ldap\Sync\Result\SyncEntryResult;
use FreeDSx\Ldap\Sync\Result\SyncIdSetResult;
use FreeDSx\Ldap\Sync\Session;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class DataSyncCompletionApplierTest extends TestCase
{
    private ChangeApplierInterface&MockObject $applier;

    private DataSyncReadiness&MockObject $readiness;

    private DataSyncSchema&MockObject $schema;

    private DataSyncCompletionApplier $subject;

    protected function setUp(): void
    {
        $this->applier = $this->createMock(ChangeApplierInterface::class);
        $this->readiness = $this->createMock(DataSyncReadiness::class);
        $this->schema = $this->createMock(DataSyncSchema::class);
        $this->subject = new DataSyncCompletionApplier(
            $this->applier,
            $this->readiness,
            $this->schema,
        );
    }

    public function test_a_completed_refresh_is_recorded_once_it_settles(): void
    {
        $calls = [];
        $this->applier
            ->method('settle')
            ->willReturnCallback(static function () use (&$calls): void {
                $calls[] = 'settle';
            });
        $this->readiness
            ->method('record')
            ->willReturnCallback(static function () use (&$calls): void {
                $calls[] = 'record';
            });
        $this->schema
            ->method('completeRefresh')
            ->willReturnCallback(static function () use (&$calls): void {
                $calls[] = 'schema';
            });

        $this->subject->completeRefresh();
        $this->subject->settle();

        self::assertSame(
            ['settle', 'record', 'schema'],
            $calls,
        );
    }

    public function test_a_completed_refresh_is_not_recorded_before_it_settles(): void
    {
        $this->readiness
            ->expects(self::never())
            ->method('record');

        $this->subject->completeRefresh();
    }

    public function test_a_completed_refresh_whose_settle_fails_is_recorded_at_the_next_settle_that_passes(): void
    {
        $settles = 0;
        $this->applier
            ->method('settle')
            ->willReturnCallback(static function () use (&$settles): void {
                $settles++;

                if ($settles === 1) {
                    throw new UnresolvedReplicaMovesException([]);
                }
            });
        $this->readiness
            ->expects(self::once())
            ->method('record');
        $this->subject->completeRefresh();
        $failed = false;

        try {
            $this->subject->settle();
        } catch (UnresolvedReplicaMovesException) {
            $failed = true;
        }
        $this->subject->settle();

        self::assertTrue($failed);
    }

    public function test_a_settle_with_no_completed_refresh_records_nothing(): void
    {
        $this->readiness
            ->expects(self::never())
            ->method('record');

        $this->subject->settle();
    }

    public function test_a_refresh_begun_again_drops_a_completion_not_yet_settled(): void
    {
        $this->readiness
            ->expects(self::never())
            ->method('record');

        $this->subject->completeRefresh();
        $this->subject->beginRefresh();
        $this->subject->settle();
    }

    public function test_a_refresh_that_will_not_finish_is_not_recorded(): void
    {
        $this->readiness
            ->expects(self::never())
            ->method('record');

        $this->subject->linkHeldValues();
        $this->subject->settle();
    }

    #[DataProvider('passedThroughProvider')]
    public function test_each_step_is_passed_to_the_applier(
        string $method,
        Closure $call,
    ): void {
        $this->applier
            ->expects(self::once())
            ->method($method);

        $call(
            $this->subject,
            $this->createStub(SyncEntryResult::class),
            $this->createStub(SyncIdSetResult::class),
            new Session(
                Session::MODE_LISTEN,
                null,
            ),
        );
    }

    /**
     * @return array<string, array{string, Closure}>
     */
    public static function passedThroughProvider(): array
    {
        return [
            'beginRefresh' => [
                'beginRefresh',
                static fn(DataSyncCompletionApplier $subject) => $subject->beginRefresh(),
            ],
            'apply' => [
                'apply',
                static fn(
                    DataSyncCompletionApplier $subject,
                    SyncEntryResult $entry,
                    SyncIdSetResult $ids,
                    Session $session,
                ) => $subject->apply(
                    $entry,
                    $session,
                ),
            ],
            'applyIdSet' => [
                'applyIdSet',
                static fn(
                    DataSyncCompletionApplier $subject,
                    SyncEntryResult $entry,
                    SyncIdSetResult $ids,
                    Session $session,
                ) => $subject->applyIdSet(
                    $ids,
                    $session,
                ),
            ],
            'settle' => [
                'settle',
                static fn(DataSyncCompletionApplier $subject) => $subject->settle(),
            ],
            'reconcile' => [
                'reconcile',
                static fn(DataSyncCompletionApplier $subject) => $subject->reconcile(),
            ],
            'completeRefresh' => [
                'completeRefresh',
                static fn(DataSyncCompletionApplier $subject) => $subject->completeRefresh(),
            ],
            'linkHeldValues' => [
                'linkHeldValues',
                static fn(DataSyncCompletionApplier $subject) => $subject->linkHeldValues(),
            ],
        ];
    }
}
