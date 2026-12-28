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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Fiber\Signals;

use FreeDSx\Ldap\Server\ServerRunner\Fiber\Signals\PcntlServerSignals;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;

use function pcntl_async_signals;
use function pcntl_signal;
use function pcntl_signal_dispatch;
use function pcntl_signal_get_handler;
use function posix_getpid;
use function posix_kill;

use const SIG_DFL;
use const SIGHUP;
use const SIGINT;
use const SIGQUIT;
use const SIGTERM;
use const SIGUSR1;
use const SIGUSR2;

final class PcntlServerSignalsTest extends TestCase
{
    use RequiresExtensionsTrait;

    /**
     * @var list<array<string, scalar>|string>
     */
    private array $asked = [];

    private PcntlServerSignals $subject;

    private bool $wasAsynchronous;

    protected function setUp(): void
    {
        $this->requirePcntl();
        $this->requirePosix();

        $this->wasAsynchronous = pcntl_async_signals(true);
        $this->subject = new PcntlServerSignals();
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
            $this->asked,
        );

        pcntl_signal_dispatch();

        self::assertSame(
            [['signal' => SIGTERM]],
            $this->asked,
        );
    }

    public function test_each_signal_asks_for_a_shutdown_or_a_reload_or_nothing(): void
    {
        $this->listen();

        foreach ([SIGINT, SIGTERM, SIGQUIT, SIGHUP, SIGUSR1, SIGUSR2] as $signal) {
            $this->send($signal);
        }
        pcntl_signal_dispatch();

        self::assertSame(
            [
                ['signal' => SIGINT],
                ['signal' => SIGTERM],
                ['signal' => SIGQUIT],
                'reload',
            ],
            $this->asked,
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
                $this->asked[] = 'earlier';
            },
        );
        $this->listen();
        $this->send(SIGTERM);

        $this->subject->restore();

        self::assertSame(
            ['earlier'],
            $this->asked,
        );
    }

    private function listen(): void
    {
        $this->subject->listen(
            function (array $cause): void {
                $this->asked[] = $cause;
            },
            function (): void {
                $this->asked[] = 'reload';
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
