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

use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\ConnectionLoss;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SharedPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageBusyException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageResourceExhaustedException;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use PDO;
use PDOException;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\DriverFailure;
use Throwable;

final class ConnectionLossTest extends TestCase
{
    private PDO $first;

    private PDO $second;

    private SharedPdoConnectionProvider $provider;

    private ConnectionLoss $subject;

    protected function setUp(): void
    {
        $this->first = new PDO('sqlite::memory:');
        $this->second = new PDO('sqlite::memory:');
        $this->provider = new SharedPdoConnectionProvider(
            $this->first,
            fn(): PDO => $this->second,
        );
        $this->subject = new ConnectionLoss(
            $this->provider,
            new PdoErrorFactory(PdoDriver::Sqlite),
        );
    }

    public function test_a_lost_connection_is_answered_as_unavailable_and_replaced(): void
    {
        $lost = DriverFailure::of(
            10,
            'disk I/O error',
        );

        $thrown = $this->thrownFor($lost);

        self::assertInstanceOf(
            StorageIoException::class,
            $thrown,
        );
        self::assertSame(
            ResultCode::UNAVAILABLE,
            $thrown->getCode(),
        );
        self::assertSame(
            $lost,
            $thrown->getPrevious(),
        );
        self::assertSame(
            $this->second,
            $this->provider->get(),
        );
    }

    public function test_another_failure_is_thrown_as_it_is_and_the_connection_kept(): void
    {
        $busy = DriverFailure::of(5);

        self::assertSame(
            $busy,
            $this->thrownFor($busy),
        );
        self::assertSame(
            $this->first,
            $this->provider->get(),
        );
    }

    public function test_a_lock_waited_for_in_vain_is_busy_and_keeps_the_connection(): void
    {
        $failure = DriverFailure::of(1205);
        $this->subject = new ConnectionLoss(
            $this->provider,
            new PdoErrorFactory(PdoDriver::Mysql),
        );

        $thrown = $this->thrownFor($failure);

        self::assertInstanceOf(
            StorageBusyException::class,
            $thrown,
        );
        self::assertSame(
            $failure,
            $thrown->getPrevious(),
        );
        self::assertSame(
            $this->first,
            $this->provider->get(),
        );
    }

    public function test_resource_exhaustion_outside_a_transaction_is_busy_and_keeps_the_connection(): void
    {
        $failure = DriverFailure::of(7);

        $thrown = $this->thrownFor($failure);

        self::assertInstanceOf(
            StorageResourceExhaustedException::class,
            $thrown,
        );
        self::assertSame(
            ResultCode::BUSY,
            $thrown->getCode(),
        );
        self::assertSame(
            $failure,
            $thrown->getPrevious(),
        );
        self::assertSame(
            $this->first,
            $this->provider->get(),
        );
    }

    private function thrownFor(PDOException $failure): Throwable
    {
        try {
            $this->subject->rethrow($failure);
        } catch (Throwable $thrown) {
            return $thrown;
        }
    }
}
