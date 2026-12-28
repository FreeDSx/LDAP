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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Runtime\Storage;

use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\ImmediateWriterQueue;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriteScope;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Initialization\ConfigurationChecks;
use FreeDSx\Ldap\Server\Initialization\Requirement\SeveralConnectionsStorageRequirement;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Storage\FiberStorageRuntime;
use FreeDSx\Ldap\Server\System\Clock\SystemClock;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class FiberStorageRuntimeTest extends TestCase
{
    private FiberStorageRuntime $subject;

    protected function setUp(): void
    {
        $this->subject = new FiberStorageRuntime(
            new EventLoopTaskSpawner(EventLoop::create()),
            new SystemClock(),
        );
    }

    public function test_it_requires_storage_that_several_connections_can_open(): void
    {
        $options = TestServerOptions::defaults();

        self::assertEquals(
            new ConfigurationChecks([new SeveralConnectionsStorageRequirement($options)]),
            $this->subject->checks($options),
        );
    }

    public function test_it_writes_in_place_even_when_told_to_serialize_swoole_writes(): void
    {
        self::assertInstanceOf(
            ImmediateWriterQueue::class,
            $this->subject->writerQueue(
                PdoConfig::forSqlite('/var/lib/ldap.sqlite')->setSerializeSwooleWrites(true),
                new WriteScope(),
                static function (): void {},
            ),
        );
    }
}
