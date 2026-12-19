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

namespace Tests\Integration\FreeDSx\Ldap\Search;

use PHPUnit\Framework\Attributes\Group;

/**
 * A silent scan stopped by a cancel or abandon under the Swoole runner over in-memory storage.
 */
#[Group('runner-twin-swoole')]
final class SilentScanCancelSwooleMemoryTest extends SilentScanCancelTestCase
{
    public static function setUpBeforeClass(): void
    {
        if (!extension_loaded('swoole')) {
            return;
        }

        static::initSharedServer(
            'ldap-server',
            'tcp',
            [
                ...static::silentScanServerArgs(),
                '--storage=memory',
                '--runner=swoole',
            ],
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
}
