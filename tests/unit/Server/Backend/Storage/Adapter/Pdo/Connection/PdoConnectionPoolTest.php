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

use Closure;
use DateInterval;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnectionPool;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoTxState;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SharedPdoConnectionProvider;
use PDO;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;

final class PdoConnectionPoolTest extends TestCase
{
    private FrozenClock $clock;

    /**
     * @var list<PDO>
     */
    private array $closed = [];

    private PdoConnectionPool $subject;

    protected function setUp(): void
    {
        $this->clock = FrozenClock::fromString('2026-01-01 00:00:00');
        $this->subject = new PdoConnectionPool(
            static fn(): PDO => new PDO('sqlite::memory:'),
            $this->clock,
        );
        $this->subject->onConnectionClosed(function (PDO $pdo): void {
            $this->closed[] = $pdo;
        });
    }

    /**
     * @return array<string, array{Closure(PdoTxState): void}>
     */
    public static function leftoverProvider(): array
    {
        return [
            'an open transaction' => [static function (PdoTxState $state): void {
                $state->depth = 1;
            }],
            'a broken transaction' => [static function (PdoTxState $state): void {
                $state->markBroken(new RuntimeException('Broken.'));
            }],
            'a lost connection' => [static function (PdoTxState $state): void {
                $state->lost = true;
            }],
        ];
    }

    public function test_connections_lent_at_the_same_time_are_not_the_same(): void
    {
        self::assertNotSame(
            $this->subject->take()->get(),
            $this->subject->take()->get(),
        );
    }

    public function test_the_connection_released_last_is_lent_first(): void
    {
        $first = $this->take();
        $last = $this->take();
        $this->subject->release($first);
        $this->subject->release($last);

        self::assertSame(
            [$last, $first],
            [$this->subject->take(), $this->subject->take()],
        );
        self::assertSame(
            [],
            $this->closed,
        );
    }

    /**
     * @param Closure(PdoTxState): void $leave
     */
    #[DataProvider('leftoverProvider')]
    public function test_a_connection_with_something_left_on_it_is_closed_rather_than_lent_again(Closure $leave): void
    {
        $connection = $this->take();
        $pdo = $connection->get();
        $leave($connection->txState());

        $this->subject->release($connection);

        self::assertSame(
            [$pdo],
            $this->closed,
        );
        self::assertNotSame(
            $pdo,
            $this->subject->take()->get(),
        );
    }

    public function test_only_so_many_connections_stay_open_without_a_use(): void
    {
        $connections = [];
        for ($taken = 0; $taken < 20; $taken++) {
            $connections[] = $this->take();
        }

        foreach ($connections as $connection) {
            $this->subject->release($connection);
        }

        self::assertCount(
            4,
            $this->closed,
        );
    }

    public function test_a_connection_idle_for_long_is_closed_rather_than_lent_again(): void
    {
        $connection = $this->take();
        $pdo = $connection->get();
        $this->subject->release($connection);

        $this->passSeconds(10);

        self::assertNotSame(
            $pdo,
            $this->subject->take()->get(),
        );
        self::assertSame(
            [$pdo],
            $this->closed,
        );
    }

    public function test_a_connection_idle_for_long_is_closed_once_another_is_released(): void
    {
        $idle = $this->take();
        $used = $this->take();
        $idlePdo = $idle->get();
        $this->subject->release($idle);

        $this->passSeconds(10);
        $this->subject->release($used);

        self::assertSame(
            [$idlePdo],
            $this->closed,
        );
        self::assertSame(
            $used,
            $this->subject->take(),
        );
    }

    public function test_an_idle_connection_is_closed_once_the_clock_is_set_back(): void
    {
        $connection = $this->take();
        $pdo = $connection->get();
        $this->subject->release($connection);

        $this->clock->setTo($this->clock->now()->sub(new DateInterval('PT1H')));

        self::assertNotSame(
            $pdo,
            $this->subject->take()->get(),
        );
        self::assertSame(
            [$pdo],
            $this->closed,
        );
    }

    public function test_a_connection_in_use_for_long_is_lent_again(): void
    {
        $connection = $this->take();
        $this->passSeconds(60);
        $this->subject->release($connection);
        $this->passSeconds(9);

        self::assertSame(
            $connection,
            $this->subject->take(),
        );
    }

    public function test_a_listener_added_later_hears_of_a_connection_already_lent(): void
    {
        $heard = [];
        $connection = $this->take();
        $pdo = $connection->get();
        $this->subject->onConnectionClosed(static function (PDO $pdo) use (&$heard): void {
            $heard[] = $pdo;
        });

        $connection->reset();

        self::assertSame(
            [$pdo],
            $heard,
        );
    }

    private function take(): SharedPdoConnectionProvider
    {
        $connection = $this->subject->take();
        $connection->get();

        return $connection;
    }

    private function passSeconds(int $seconds): void
    {
        $this->clock->setTo($this->clock->now()->add(new DateInterval("PT{$seconds}S")));
    }
}
