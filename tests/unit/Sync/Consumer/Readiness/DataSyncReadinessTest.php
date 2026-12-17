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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncMarker;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncReadiness;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncScope;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class DataSyncReadinessTest extends TestCase
{
    use ServerContainerTrait;

    private DataSyncMarker $marker;

    private DataSyncScope $scope;

    private DataSyncReadiness $subject;

    protected function setUp(): void
    {
        $this->marker = new DataSyncMarker(
            $this->fromContainer(ReadEntryInterface::class),
            $this->fromContainer(WriteEntryInterface::class),
        );
        $this->scope = new DataSyncScope(
            new Dn('dc=foo,dc=bar'),
            '(objectClass=*)',
        );
        $this->subject = new DataSyncReadiness(
            $this->marker,
            $this->scope,
        );
    }

    public function test_a_replica_with_no_completed_refresh_is_not_ready(): void
    {
        self::assertFalse($this->subject->isReady());
    }

    public function test_a_replica_is_ready_once_a_refresh_completes(): void
    {
        $this->subject->record();

        self::assertTrue($this->subject->isReady());
    }

    public function test_a_refresh_completed_under_another_base_is_not_ready(): void
    {
        $this->marker->write(new DataSyncScope(
            new Dn('dc=baz'),
            '(objectClass=*)',
        ));

        self::assertFalse($this->subject->isReady());
    }

    public function test_a_refresh_completed_under_another_filter_is_not_ready(): void
    {
        $this->marker->write(new DataSyncScope(
            new Dn('dc=foo,dc=bar'),
            '(cn=*)',
        ));

        self::assertFalse($this->subject->isReady());
    }

    public function test_a_base_spelled_another_way_is_the_same_scope(): void
    {
        $this->marker->write(new DataSyncScope(
            new Dn('DC=Foo,DC=Bar'),
            '(objectClass=*)',
        ));

        self::assertTrue($this->subject->isReady());
    }

    public function test_a_refresh_completed_later_under_its_scope_makes_it_ready(): void
    {
        $this->marker->write(new DataSyncScope(
            new Dn('dc=baz'),
            '(objectClass=*)',
        ));
        $before = $this->subject->isReady();

        $this->subject->record();

        self::assertSame(
            [false, true],
            [$before, $this->subject->isReady()],
        );
    }

    public function test_a_ready_answer_is_kept_without_reading_the_marker_again(): void
    {
        $marker = $this->createMock(DataSyncMarker::class);
        $marker
            ->expects(self::once())
            ->method('read')
            ->willReturn($this->scope);
        $subject = new DataSyncReadiness(
            $marker,
            $this->scope,
        );

        self::assertSame(
            [true, true],
            [$subject->isReady(), $subject->isReady()],
        );
    }

    public function test_a_not_ready_answer_reads_the_marker_again(): void
    {
        $marker = $this->createMock(DataSyncMarker::class);
        $marker
            ->expects(self::exactly(2))
            ->method('read')
            ->willReturnOnConsecutiveCalls(
                null,
                $this->scope,
            );
        $subject = new DataSyncReadiness(
            $marker,
            $this->scope,
        );

        self::assertSame(
            [false, true],
            [$subject->isReady(), $subject->isReady()],
        );
    }

    public function test_a_refresh_completed_again_under_the_same_scope_writes_nothing(): void
    {
        $marker = $this->createMock(DataSyncMarker::class);
        $marker
            ->method('read')
            ->willReturn($this->scope);
        $marker
            ->expects(self::never())
            ->method('write');

        (new DataSyncReadiness(
            $marker,
            $this->scope,
        ))->record();
    }
}
