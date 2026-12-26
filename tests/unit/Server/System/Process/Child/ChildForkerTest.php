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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Process\Child;

use FreeDSx\Ldap\Server\System\Process\Child\ChildForker;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;

use function in_array;
use function is_array;
use function pcntl_sigprocmask;

use const SIG_UNBLOCK;
use const SIGTERM;
use const SIGUSR1;
use const SIGUSR2;
use const SIGWINCH;

final class ChildForkerTest extends TestCase
{
    use RequiresExtensionsTrait;

    private ChildForker $subject;

    protected function setUp(): void
    {
        $this->requirePcntl();

        $this->subject = new ChildForker();
    }

    public function test_the_signals_are_held_only_while_the_work_runs(): void
    {
        $heldDuring = $this->subject->withSignalsHeld(fn(): bool => $this->isTermBlocked());

        self::assertSame(
            [true, false],
            [
                $heldDuring,
                $this->isTermBlocked(),
            ],
        );
    }

    public function test_a_hold_inside_another_leaves_the_signals_held_until_the_outer_one_ends(): void
    {
        $heldAfterInner = $this->subject->withSignalsHeld(function (): bool {
            $this->subject->withSignalsHeld(static fn(): null => null);

            return $this->isTermBlocked();
        });

        self::assertSame(
            [true, false],
            [
                $heldAfterInner,
                $this->isTermBlocked(),
            ],
        );
    }

    public function test_the_signals_are_released_when_the_work_throws(): void
    {
        $thrown = null;
        try {
            $this->subject->withSignalsHeld(static function (): never {
                throw new RuntimeException('Work failure.');
            });
        } catch (RuntimeException $e) {
            $thrown = $e->getMessage();
        }

        self::assertSame(
            ['Work failure.', false],
            [
                $thrown,
                $this->isTermBlocked(),
            ],
        );
    }

    public function test_the_signals_that_tell_a_child_of_a_reload_are_held(): void
    {
        $held = $this->subject->withSignalsHeld(fn(): array => [
            $this->isBlocked(SIGUSR1),
            $this->isBlocked(SIGUSR2),
        ]);

        self::assertSame(
            [true, true],
            $held,
        );
    }

    private function isTermBlocked(): bool
    {
        return $this->isBlocked(SIGTERM);
    }

    private function isBlocked(int $signal): bool
    {
        $current = [];
        pcntl_sigprocmask(
            SIG_UNBLOCK,
            [SIGWINCH],
            $current,
        );

        return is_array($current) && in_array(
            $signal,
            $current,
            true,
        );
    }
}
