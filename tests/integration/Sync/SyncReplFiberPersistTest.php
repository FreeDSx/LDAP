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
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\AnyPlatformRunnerTrait;

/**
 * refreshAndPersist under the fiber runner.
 */
#[Group('runner-twin-fiber')]
final class SyncReplFiberPersistTest extends SyncReplPersistTestCase
{
    use AnyPlatformRunnerTrait;

    public static function setUpBeforeClass(): void
    {
        static::initSharedServer(
            'ldap-server',
            'tcp',
            [
                ...static::persistServerArgs(),
                '--runner=fiber',
            ],
        );
    }

    public static function tearDownAfterClass(): void
    {
        static::tearDownSharedServer();
    }
}
