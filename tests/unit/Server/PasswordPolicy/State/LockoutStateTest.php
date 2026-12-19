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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy\State;

use DateTimeImmutable;
use DateTimeZone;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Server\PasswordPolicy\State\LockoutState;
use PHPUnit\Framework\TestCase;

final class LockoutStateTest extends TestCase
{
    public function test_failure_count_since_filters_old_entries(): void
    {
        $lockout = new LockoutState(failureTimes: [
            GeneralizedTime::parse('20250101000000Z'),
            GeneralizedTime::parse('20250105000000Z'),
            GeneralizedTime::parse('20250110000000Z'),
        ]);

        $threshold = new DateTimeImmutable(
            '2025-01-04T00:00:00Z',
            new DateTimeZone('UTC'),
        );

        self::assertSame(
            2,
            $lockout->failureCountSince($threshold),
        );
    }
}
