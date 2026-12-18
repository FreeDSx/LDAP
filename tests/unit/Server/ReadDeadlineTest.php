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

namespace Tests\Unit\FreeDSx\Ldap\Server;

use DateInterval;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\ReadDeadline;
use FreeDSx\Ldap\Server\SearchLimits;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;

final class ReadDeadlineTest extends TestCase
{
    private FrozenClock $clock;

    protected function setUp(): void
    {
        $this->clock = FrozenClock::fromString('2026-01-01 00:00:00');
    }

    public function test_a_deadline_not_yet_reached_passes_the_check(): void
    {
        $deadline = ReadDeadline::after(
            2,
            $this->clock,
        );
        $this->advance('PT1S');

        $deadline->assertNotPassed();

        self::assertSame(
            1,
            $deadline->limitsLeft(new SearchLimits())->maxSearchTimeLimit(),
        );
    }

    public function test_a_passed_deadline_fails_the_check_with_time_limit_exceeded(): void
    {
        $deadline = ReadDeadline::after(
            1,
            $this->clock,
        );
        $this->advance('PT1S');

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::TIME_LIMIT_EXCEEDED);

        $deadline->assertNotPassed();
    }

    public function test_no_time_limit_never_passes(): void
    {
        $deadline = ReadDeadline::after(
            0,
            $this->clock,
        );
        $this->advance('P1D');

        $deadline->assertNotPassed();

        self::assertNull($deadline->at);
    }

    private function advance(string $interval): void
    {
        $this->clock->setTo($this->clock->now()->add(new DateInterval($interval)));
    }
}
