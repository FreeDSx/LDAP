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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration;

use DateTimeImmutable;
use FreeDSx\Ldap\Server\Configuration\ThrottledReloadRequester;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\RecordingReloadRequester;

final class ThrottledReloadRequesterTest extends TestCase
{
    public function test_a_request_soon_after_another_is_dropped(): void
    {
        $requests = new RecordingReloadRequester();
        $clock = FrozenClock::fromString('2026-10-12T10:00:00Z');
        $subject = new ThrottledReloadRequester(
            $requests,
            $clock,
        );
        $made = [];

        foreach (['10:00:00', '10:00:09', '10:00:10', '10:00:11'] as $time) {
            $clock->setTo(new DateTimeImmutable("2026-10-12T{$time}Z"));
            $subject->request();
            $made[$time] = $requests->requests;
        }

        self::assertSame(
            [
                '10:00:00' => 1,
                '10:00:09' => 1,
                '10:00:10' => 2,
                '10:00:11' => 2,
            ],
            $made,
        );
    }
}
