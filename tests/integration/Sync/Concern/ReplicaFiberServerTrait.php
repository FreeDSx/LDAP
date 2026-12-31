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

use function extension_loaded;

/**
 * Shares one read-only replica under the Fiber runner between a class's tests.
 */
trait ReplicaFiberServerTrait
{
    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();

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

    /**
     * A pool where the platform has one, whose syncs run in a process of their own.
     */
    protected static function runnerArgs(): array
    {
        return [
            '--runner=fiber',
            extension_loaded('pcntl') ? '--workers=2' : '--workers=1',
        ];
    }
}
