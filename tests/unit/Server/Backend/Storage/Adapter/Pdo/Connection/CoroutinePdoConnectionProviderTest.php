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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\CoroutinePdoConnectionProvider;
use PDO;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;

use function Swoole\Coroutine\run;

final class CoroutinePdoConnectionProviderTest extends TestCase
{
    use RequiresExtensionsTrait;

    private CoroutinePdoConnectionProvider $subject;

    protected function setUp(): void
    {
        $this->requireSwoole();

        $this->subject = new CoroutinePdoConnectionProvider(
            static fn(): PDO => new PDO('sqlite::memory:'),
        );
    }

    public function test_it_notifies_listeners_when_the_coroutine_ends(): void
    {
        $released = [];
        $this->subject->onConnectionReleased(static function (PDO $pdo) use (&$released): void {
            $released[] = $pdo;
        });

        $opened = null;
        run(function () use (&$opened, &$released): void {
            $opened = $this->subject->get();

            self::assertSame(
                [],
                $released,
                'The connection is still in use while the coroutine runs.',
            );
        });

        self::assertSame(
            [$opened],
            $released,
        );
    }

    public function test_a_discarded_connection_is_replaced_on_its_next_use_in_the_coroutine(): void
    {
        $released = [];
        $this->subject->onConnectionReleased(static function (PDO $pdo) use (&$released): void {
            $released[] = $pdo;
        });

        $first = null;
        $next = null;
        run(function () use (&$first, &$next): void {
            $first = $this->subject->get();
            $this->subject->discard();
            $next = $this->subject->get();
        });

        self::assertNotSame(
            $first,
            $next,
        );
        self::assertSame(
            [$first, $next],
            $released,
        );
    }

    public function test_a_discarded_connection_is_kept_until_the_transaction_open_on_it_ends(): void
    {
        $kept = false;
        run(function () use (&$kept): void {
            $first = $this->subject->get();
            $this->subject->txState()->depth = 1;
            $this->subject->discard();
            $kept = $this->subject->get() === $first;
            $this->subject->txState()->depth = 0;
        });

        self::assertTrue($kept);
    }

    public function test_a_broken_transaction_refuses_its_connection_with_the_failure_that_broke_it(): void
    {
        $cause = new RuntimeException('The savepoint could not be rolled back.');
        $refused = null;
        run(function () use ($cause, &$refused): void {
            $this->subject->get();
            $this->subject->txState()->depth = 1;
            $this->subject->txState()->markBroken($cause);

            try {
                $this->subject->get();
            } catch (RuntimeException $e) {
                $refused = $e;
            }
            $this->subject->txState()->depth = 0;
        });

        self::assertSame(
            $cause,
            $refused,
        );
    }

    public function test_a_read_apart_uses_a_connection_released_after_it(): void
    {
        $released = [];
        $this->subject->onConnectionReleased(static function (PDO $pdo) use (&$released): void {
            $released[] = $pdo;
        });
        $result = [];

        run(function () use (&$result, &$released): void {
            $held = $this->subject->get();
            $this->subject->txState()->depth = 1;
            [$apart, $depth] = $this->subject->apart(fn(): array => [
                $this->subject->get(),
                $this->subject->txState()->depth,
            ]);
            $result = [
                $apart === $held,
                $depth,
                $released === [$apart],
                $this->subject->get() === $held,
                $this->subject->txState()->depth,
            ];
            $this->subject->txState()->depth = 0;
        });

        self::assertSame(
            [false, 0, true, true, 1],
            $result,
        );
    }

    public function test_it_notifies_nothing_when_no_connection_was_opened(): void
    {
        $released = [];
        $this->subject->onConnectionReleased(static function (PDO $pdo) use (&$released): void {
            $released[] = $pdo;
        });

        run(static fn() => null);

        self::assertSame(
            [],
            $released,
        );
    }
}
