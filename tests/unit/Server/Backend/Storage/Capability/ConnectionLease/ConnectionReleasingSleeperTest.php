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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Capability\ConnectionLease;

use FreeDSx\Ldap\Server\Backend\Storage\Capability\ConnectionLease\ConnectionLeaseInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ConnectionLease\ConnectionReleasingSleeper;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\CallbackSleeper;

final class ConnectionReleasingSleeperTest extends TestCase
{
    public function test_the_storage_connection_is_released_before_the_pause(): void
    {
        $log = new CallLog();
        $connection = $this->createMock(ConnectionLeaseInterface::class);
        $connection
            ->method('release')
            ->willReturnCallback(static fn() => $log->record('release'));
        $subject = new ConnectionReleasingSleeper(
            new CallbackSleeper(static fn() => $log->record('pause')),
            $connection,
        );

        $subject->sleep(0.5);

        self::assertSame(
            ['release', 'pause'],
            $log->entries,
        );
    }
}
