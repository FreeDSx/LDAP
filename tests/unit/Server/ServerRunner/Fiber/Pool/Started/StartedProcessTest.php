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

use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Started\ControlConnection;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Started\ControlMessage;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Started\StartedProcess;
use FreeDSx\Ldap\Server\System\Process\Script\ScriptProcess;
use FreeDSx\Socket\SocketInterface;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;

final class StartedProcessTest extends TestCase
{
    private ScriptProcess&MockObject $script;

    private SocketInterface&Stub $socket;

    private FrozenClock $clock;

    private StartedProcess $subject;

    protected function setUp(): void
    {
        $this->script = $this->createMock(ScriptProcess::class);
        $this->script
            ->method('isRunning')
            ->willReturn(true);
        $this->socket = $this->createStub(SocketInterface::class);
        $this->clock = FrozenClock::fromString('2027-01-01T00:00:00Z');
        $this->subject = new StartedProcess(
            $this->script,
            new ControlConnection($this->socket),
            [],
            $this->clock,
        );
    }

    public function test_a_process_that_never_opens_the_listener_is_killed(): void
    {
        $this->socket
            ->method('readAvailable')
            ->willReturn('');
        $this->script
            ->expects(self::once())
            ->method('kill');

        $this->subject->reap();
        $this->passTheTimeToOpen();
        $this->subject->reap();
    }

    public function test_a_process_that_has_opened_the_listener_is_left_running(): void
    {
        $this->socket
            ->method('readAvailable')
            ->willReturn(ControlMessage::Opened->value);
        $this->script
            ->expects(self::never())
            ->method('kill');

        $this->subject->reap();
        $this->passTheTimeToOpen();
        $this->subject->reap();
    }

    private function passTheTimeToOpen(): void
    {
        $this->clock->setTo($this->clock->now()->modify('+31 seconds'));
    }
}
