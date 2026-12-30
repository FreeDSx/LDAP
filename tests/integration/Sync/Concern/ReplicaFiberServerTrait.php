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

use Tests\Integration\FreeDSx\Ldap\Runner\Concern\FiberRunnerTrait;

/**
 * Shares one read-only replica under the Fiber runner between a class's tests.
 */
trait ReplicaFiberServerTrait
{
    use FiberRunnerTrait;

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
}
