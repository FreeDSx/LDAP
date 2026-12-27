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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Clock\Sleeper;

use FreeDSx\Ldap\Server\System\Clock\Sleeper\CoroutineStoppableSleeper;
use PHPUnit\Framework\TestCase;
use Swoole\Coroutine;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;

final class CoroutineStoppableSleeperTest extends TestCase
{
    use RequiresExtensionsTrait;

    private CoroutineStoppableSleeper $subject;

    protected function setUp(): void
    {
        $this->requireSwoole();

        $this->subject = new CoroutineStoppableSleeper();
    }

    public function test_it_sleeps_the_duration_when_not_stopped(): void
    {
        self::assertGreaterThanOrEqual(
            4.0,
            $this->millisecondsSleeping(0.005),
        );
    }

    public function test_a_stop_from_another_coroutine_ends_a_sleep_at_once(): void
    {
        $elapsed = 0.0;

        Coroutine\run(function () use (&$elapsed): void {
            Coroutine::create(function () use (&$elapsed): void {
                $started = microtime(true);
                $this->subject->sleep(5.0);
                $elapsed = (microtime(true) - $started) * 1000;
            });
            Coroutine::create(function (): void {
                Coroutine::sleep(0.01);
                $this->subject->stop();
            });
        });

        self::assertLessThan(
            1000.0,
            $elapsed,
        );
    }

    public function test_one_stop_ends_the_sleep_of_every_coroutine_waiting(): void
    {
        $started = microtime(true);

        Coroutine\run(function (): void {
            foreach ([5.0, 6.0, 7.0] as $seconds) {
                Coroutine::create(function () use ($seconds): void {
                    $this->subject->sleep($seconds);
                });
            }
            Coroutine::create(function (): void {
                Coroutine::sleep(0.01);
                $this->subject->stop();
            });
        });

        self::assertLessThan(
            1000.0,
            (microtime(true) - $started) * 1000,
        );
    }

    public function test_a_stop_outside_any_coroutine_makes_later_sleeps_return_at_once(): void
    {
        $this->millisecondsSleeping(0.001);

        $this->subject->stop();

        self::assertLessThan(
            1000.0,
            $this->millisecondsSleeping(5.0),
        );
    }

    public function test_a_stop_before_any_sleep_makes_the_first_one_return_at_once(): void
    {
        $this->subject->stop();
        $this->subject->stop();

        self::assertLessThan(
            1000.0,
            $this->millisecondsSleeping(5.0),
        );
    }

    private function millisecondsSleeping(float $seconds): float
    {
        $elapsed = 0.0;

        Coroutine\run(function () use ($seconds, &$elapsed): void {
            $started = microtime(true);
            $this->subject->sleep($seconds);
            $elapsed = (microtime(true) - $started) * 1000;
        });

        return $elapsed;
    }
}
