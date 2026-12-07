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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Swoole\Shared;

use FreeDSx\Ldap\Server\ServerRunner\Swoole\Shared\ReloadState;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;

final class ReloadStateTest extends TestCase
{
    use RequiresExtensionsTrait;

    private ReloadState $subject;

    protected function setUp(): void
    {
        $this->requireSwoole();

        $this->subject = new ReloadState();
    }

    public function test_a_server_that_never_reloaded_has_requested_and_applied_no_round(): void
    {
        self::assertSame(
            [0, 0],
            [$this->subject->requested(), $this->subject->applied()],
        );
    }

    public function test_a_request_opens_a_round(): void
    {
        $this->subject->request();

        self::assertSame(
            1,
            $this->subject->requested(),
        );
    }

    public function test_a_request_joins_a_round_no_worker_has_begun(): void
    {
        $this->subject->request();
        $this->subject->request();

        self::assertSame(
            1,
            $this->subject->requested(),
        );
    }

    public function test_a_request_opens_the_next_round_once_a_worker_has_begun_the_newest(): void
    {
        $this->subject->request();
        $this->subject->markBegun(1);
        $this->subject->request();

        self::assertSame(
            2,
            $this->subject->requested(),
        );
    }

    public function test_rounds_begun_out_of_order_keep_the_newest(): void
    {
        $this->subject->request();
        $this->subject->markBegun(1);
        $this->subject->request();
        $this->subject->markBegun(2);
        $this->subject->markBegun(1);
        $this->subject->request();

        self::assertSame(
            3,
            $this->subject->requested(),
        );
    }

    public function test_rounds_applied_out_of_order_keep_the_newest(): void
    {
        $this->subject->markApplied(2);
        $this->subject->markApplied(1);

        self::assertSame(
            2,
            $this->subject->applied(),
        );
    }
}
