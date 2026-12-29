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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnectionProviderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoTxState;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\RoutingPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\StorageConnections;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriteScope;
use PDO;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class RoutingPdoConnectionProviderTest extends TestCase
{
    private PdoConnectionProviderInterface&MockObject $reads;

    private PdoConnectionProviderInterface&MockObject $writes;

    private PdoConnectionProviderInterface&MockObject $longReads;

    private WriteScope $scope;

    private RoutingPdoConnectionProvider $subject;

    protected function setUp(): void
    {
        $this->reads = $this->createMock(PdoConnectionProviderInterface::class);
        $this->writes = $this->createMock(PdoConnectionProviderInterface::class);
        $this->longReads = $this->createMock(PdoConnectionProviderInterface::class);
        $this->scope = new WriteScope();

        $this->subject = new RoutingPdoConnectionProvider(
            new StorageConnections(
                $this->reads,
                $this->writes,
                $this->longReads,
            ),
            $this->scope,
        );
    }

    public function test_a_caller_outside_the_writer_gets_the_reads_connection(): void
    {
        $pdo = new PDO('sqlite::memory:');
        $this->reads
            ->method('get')
            ->willReturn($pdo);
        $this->writes
            ->expects(self::never())
            ->method('get');

        self::assertSame(
            $pdo,
            $this->subject->get(),
        );
    }

    public function test_the_writer_gets_the_writes_connection(): void
    {
        $pdo = new PDO('sqlite::memory:');
        $this->writes
            ->method('get')
            ->willReturn($pdo);
        $this->reads
            ->expects(self::never())
            ->method('get');

        $this->scope->enter();
        try {
            $connection = $this->subject->get();
        } finally {
            $this->scope->leave();
        }

        self::assertSame(
            $pdo,
            $connection,
        );
    }

    public function test_the_transaction_state_follows_the_connection(): void
    {
        $state = new PdoTxState();
        $this->writes
            ->method('txState')
            ->willReturn($state);

        $this->scope->enter();
        try {
            $txState = $this->subject->txState();
        } finally {
            $this->scope->leave();
        }

        self::assertSame(
            $state,
            $txState,
        );
    }

    public function test_a_caller_outside_the_writer_discards_the_reads_connection(): void
    {
        $this->reads
            ->expects(self::once())
            ->method('discard');
        $this->writes
            ->expects(self::never())
            ->method('discard');

        $this->subject->discard();
    }

    public function test_the_writer_discards_the_writes_connection(): void
    {
        $this->writes
            ->expects(self::once())
            ->method('discard');
        $this->reads
            ->expects(self::never())
            ->method('discard');

        $this->scope->enter();
        try {
            $this->subject->discard();
        } finally {
            $this->scope->leave();
        }
    }

    public function test_the_writer_reads_apart_from_the_writes_connection(): void
    {
        $this->writes
            ->expects(self::once())
            ->method('apart')
            ->willReturn('read');
        $this->reads
            ->expects(self::never())
            ->method('apart');

        $this->scope->enter();
        try {
            $read = $this->subject->apart(static fn(): string => 'unused');
        } finally {
            $this->scope->leave();
        }

        self::assertSame(
            'read',
            $read,
        );
    }

    public function test_a_caller_outside_the_writer_releases_both_connections_that_it_read_with(): void
    {
        $this->reads
            ->expects(self::once())
            ->method('release');
        $this->longReads
            ->expects(self::once())
            ->method('release');
        $this->writes
            ->expects(self::never())
            ->method('release');

        $this->subject->release();
    }

    public function test_reset_resets_every_connection(): void
    {
        $this->reads
            ->expects(self::once())
            ->method('reset');
        $this->writes
            ->expects(self::once())
            ->method('reset');
        $this->longReads
            ->expects(self::once())
            ->method('reset');

        $this->subject->reset();
    }

    public function test_a_release_listener_hears_about_the_connections_that_it_can_be_given(): void
    {
        $listener = static function (PDO $pdo): void {};

        $this->reads
            ->expects(self::once())
            ->method('onConnectionClosed')
            ->with($listener);
        $this->writes
            ->expects(self::once())
            ->method('onConnectionClosed')
            ->with($listener);
        $this->longReads
            ->expects(self::never())
            ->method('onConnectionClosed');

        $this->subject->onConnectionClosed($listener);
    }
}
