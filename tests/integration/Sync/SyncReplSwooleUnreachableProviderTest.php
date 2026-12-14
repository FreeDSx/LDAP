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

namespace Tests\Integration\FreeDSx\Ldap\Sync;

use PHPUnit\Framework\Attributes\Group;

/**
 * A replica with no provider to reach, under the Swoole runner.
 */
#[Group('runner-twin-swoole')]
final class SyncReplSwooleUnreachableProviderTest extends SyncReplUnreachableProviderTestCase
{
    public static function setUpBeforeClass(): void
    {
        if (!extension_loaded('swoole')) {
            return;
        }

        static::initSharedServer(
            'ldap-replica',
            'tcp',
            static::serverArgs(),
        );
    }

    public static function tearDownAfterClass(): void
    {
        static::tearDownSharedServer();
    }

    public function setUp(): void
    {
        $this->requireSwoole();

        parent::setUp();
    }

    protected static function serverArgs(): array
    {
        return [
            ...parent::serverArgs(),
            '--runner=swoole',
        ];
    }
}
