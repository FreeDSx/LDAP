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

namespace Tests\Integration\FreeDSx\Ldap\Sync\Concern;

/**
 * Shares one read-only replica under the Swoole runner between a class's tests.
 */
trait ReplicaSwooleServerTrait
{
    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();

        if (!extension_loaded('swoole')) {
            return;
        }

        static::initSharedServer(
            'ldap-replica',
            'tcp',
            [
                ...static::runnerArgs(),
                '--monitor',
            ],
        );
    }

    public static function tearDownAfterClass(): void
    {
        parent::tearDownAfterClass();
        static::tearDownSharedServer();
    }

    public function setUp(): void
    {
        $this->requireSwoole();

        parent::setUp();
    }

    /**
     * A pool, which runs the replica's syncs in a process of their own that every serving worker follows.
     */
    protected static function runnerArgs(): array
    {
        return ['--runner=swoole', '--workers=2'];
    }
}
