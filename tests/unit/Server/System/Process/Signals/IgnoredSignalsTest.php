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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Process\Signals;

use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use FreeDSx\Ldap\Server\System\Process\Signals\IgnoredSignals;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;

use function array_fill_keys;
use function array_keys;
use function pcntl_signal;
use function pcntl_signal_get_handler;

use const SIG_IGN;
use const SIGHUP;
use const SIGINT;
use const SIGQUIT;
use const SIGTERM;
use const SIGUSR1;
use const SIGUSR2;

final class IgnoredSignalsTest extends TestCase
{
    use RequiresExtensionsTrait;

    /**
     * @var array<int, callable|int>
     */
    private array $handlers = [];

    protected function setUp(): void
    {
        $this->requirePcntl();

        foreach ([SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGUSR1, SIGUSR2] as $signal) {
            $this->handlers[$signal] = pcntl_signal_get_handler($signal);
        }
    }

    protected function tearDown(): void
    {
        foreach ($this->handlers as $signal => $handler) {
            pcntl_signal(
                $signal,
                $handler,
            );
        }
    }

    public function test_it_ignores_every_signal_that_stops_or_reloads_a_server(): void
    {
        (new IgnoredSignals())->install();

        self::assertSame(
            array_fill_keys(
                array_keys($this->handlers),
                SIG_IGN,
            ),
            $this->currentHandlers(),
        );
    }

    public function test_it_leaves_the_signals_alone_when_the_function_to_handle_them_is_disabled(): void
    {
        $php = $this->createStub(PhpRuntime::class);
        $php
            ->method('hasExtension')
            ->willReturn(true);
        $php
            ->method('hasFunction')
            ->willReturn(false);

        (new IgnoredSignals($php))->install();

        self::assertSame(
            $this->handlers,
            $this->currentHandlers(),
        );
    }

    /**
     * @return array<int, callable|int>
     */
    private function currentHandlers(): array
    {
        $handlers = [];
        foreach (array_keys($this->handlers) as $signal) {
            $handlers[$signal] = pcntl_signal_get_handler($signal);
        }

        return $handlers;
    }
}
