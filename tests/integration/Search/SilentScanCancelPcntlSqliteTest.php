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
 * A silent scan stopped by a cancel or abandon under the PCNTL runner over SQLite.
 */
#[Group('runner-twin-pcntl')]
final class SilentScanCancelPcntlSqliteTest extends SilentBurstCancelTestCase
{
    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();

        if (!extension_loaded('pcntl')) {
            return;
        }

        static::initSharedServer(
            'ldap-server',
            'tcp',
            [
                ...static::silentScanServerArgs(),
                '--storage=sqlite',
            ],
        );
    }

    public static function tearDownAfterClass(): void
    {
        parent::tearDownAfterClass();
        static::tearDownSharedServer();
    }
}
