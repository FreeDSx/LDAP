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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool;

use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\SharedListener;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\WorkerBalance;
use FreeDSx\Socket\SocketServerInterface;
use PHPUnit\Framework\TestCase;

final class SharedListenerTest extends TestCase
{
    public function test_it_awaits_its_turn_but_not_another_client_when_a_worker_took_the_first(): void
    {
        $listener = $this->createMock(SocketServerInterface::class);
        $listener
            ->method('awaitClient')
            ->willReturn(true);
        $listener
            ->expects(self::once())
            ->method('accept')
            ->with(0.0)
            ->willReturn(null);
        $balance = $this->createMock(WorkerBalance::class);
        $balance
            ->expects(self::once())
            ->method('awaitTurn');
        $subject = new SharedListener(
            $listener,
            $balance,
        );

        self::assertNull($subject->accept(5.0));
    }
}
