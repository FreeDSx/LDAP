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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Started;

use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Started\LockedListener;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\System\Files\SharedFile;
use FreeDSx\Socket\SocketInterface;
use FreeDSx\Socket\SocketServerInterface;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class LockedListenerTest extends TestCase
{
    private SocketServerInterface&MockObject $listener;

    private SharedFile $lockOfThisProcess;

    private SharedFile $lockOfAnother;

    private LockedListener $subject;

    protected function setUp(): void
    {
        $this->listener = $this->createMock(SocketServerInterface::class);
        $this->listener
            ->method('awaitClient')
            ->willReturn(true);
        $this->lockOfAnother = SharedFile::create();
        $this->lockOfThisProcess = SharedFile::open($this->lockOfAnother->path());
        $this->subject = new LockedListener(
            $this->listener,
            $this->lockOfThisProcess,
            $this->createStub(SleeperInterface::class),
        );
    }

    public function test_a_client_is_left_to_the_process_that_holds_the_lock(): void
    {
        $this->lockOfAnother->tryLock();
        $this->listener
            ->expects(self::never())
            ->method('accept');

        self::assertNull($this->subject->accept(0.5));
    }

    public function test_a_client_is_accepted_without_waiting_and_the_lock_given_back(): void
    {
        $client = $this->createStub(SocketInterface::class);
        $this->listener
            ->expects(self::once())
            ->method('accept')
            ->with(0.0)
            ->willReturn($client);

        self::assertSame(
            $client,
            $this->subject->accept(0.5),
        );
        self::assertTrue($this->lockOfAnother->tryLock());
    }
}
