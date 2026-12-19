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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Provider\Source;

use DateInterval;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OperationSignalledException;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\NoOperationSignal;
use FreeDSx\Ldap\Server\ReadDeadline;
use FreeDSx\Ldap\Sync\Provider\Source\SyncReadGuard;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Storage\ScriptedOperationSignal;

final class SyncReadGuardTest extends TestCase
{
    public function test_a_signal_the_consumer_sent_stops_the_read(): void
    {
        $this->expectException(OperationSignalledException::class);

        (new SyncReadGuard(new ScriptedOperationSignal()))->beforeRecord();
    }

    public function test_a_signal_never_armed_is_not_checked(): void
    {
        $this->expectNotToPerformAssertions();

        (new SyncReadGuard(new ScriptedOperationSignal(armed: false)))->beforeRecord();
    }

    public function test_a_passed_deadline_stops_the_read_for_time(): void
    {
        $clock = FrozenClock::fromString('2026-01-01 00:00:00');
        $deadline = ReadDeadline::after(
            1,
            $clock,
        );
        $clock->setTo($clock->now()->add(new DateInterval('PT2S')));

        try {
            (new SyncReadGuard(
                new NoOperationSignal(),
                $deadline,
            ))->beforeRecord();
            self::fail('The read was not stopped for time.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::TIME_LIMIT_EXCEEDED,
                $e->getCode(),
            );
        }
    }
}
