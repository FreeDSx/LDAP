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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Fiber;

use FreeDSx\Ldap\Server\ServerRunner\Fiber\ServerSignals;
use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;

final class ServerSignalsTest extends TestCase
{
    use RequiresExtensionsTrait;

    private ServerSignals $subject;

    /**
     * @var list<int|string>
     */
    private array $received = [];

    private bool $wasAsynchronous;

    protected function setUp(): void
    {
        $this->requirePcntl();
        $this->requirePosix();

        $this->wasAsynchronous = pcntl_async_signals(true);
        $this->subject = new ServerSignals(new PhpRuntime());
    }

    protected function tearDown(): void
    {
        if (!isset($this->subject)) {
            return;
        }

        $this->subject->restore();
        pcntl_signal(
            SIGTERM,
            SIG_DFL,
        );
        pcntl_async_signals($this->wasAsynchronous);
    }

    public function test_a_signal_is_left_for_the_event_loop_to_handle(): void
    {
        $this->listen();
        $this->send(SIGTERM);

        self::assertSame(
            [],
            $this->received,
        );

        pcntl_signal_dispatch();

        self::assertSame(
            [SIGTERM],
            $this->received,
        );
    }

    public function test_a_hangup_requests_a_reload(): void
    {
        $this->listen();
        $this->send(SIGHUP);
        pcntl_signal_dispatch();

        self::assertSame(
            ['reload'],
            $this->received,
        );
    }

    #[TestWith([true])]
    #[TestWith([false])]
    public function test_it_puts_back_how_signals_were_handled_before(bool $isAsynchronous): void
    {
        $earlier = static fn(): null => null;
        pcntl_signal(
            SIGTERM,
            $earlier,
        );
        pcntl_async_signals($isAsynchronous);
        $this->listen();

        $this->subject->restore();

        self::assertSame(
            $isAsynchronous,
            pcntl_async_signals(),
        );
        self::assertSame(
            [$earlier, SIG_DFL],
            [
                pcntl_signal_get_handler(SIGTERM),
                pcntl_signal_get_handler(SIGHUP),
            ],
        );
    }

    public function test_a_signal_still_waiting_at_the_end_goes_to_the_earlier_handler(): void
    {
        pcntl_signal(
            SIGTERM,
            function (): void {
                $this->received[] = 'earlier';
            },
        );
        $this->listen();
        $this->send(SIGTERM);

        $this->subject->restore();

        self::assertSame(
            ['earlier'],
            $this->received,
        );
    }

    public function test_signals_are_left_alone_without_the_extension(): void
    {
        $runtime = $this->createMock(PhpRuntime::class);
        $runtime
            ->method('hasExtension')
            ->with('pcntl')
            ->willReturn(false);
        $this->subject = new ServerSignals($runtime);
        $this->listen();

        self::assertSame(
            [true, SIG_DFL],
            [
                pcntl_async_signals(),
                pcntl_signal_get_handler(SIGTERM),
            ],
        );
    }

    private function listen(): void
    {
        $this->subject->listen(
            function (int $signal): void {
                $this->received[] = $signal;
            },
            function (): void {
                $this->received[] = 'reload';
            },
        );
    }

    private function send(int $signal): void
    {
        posix_kill(
            posix_getpid(),
            $signal,
        );
    }
}
