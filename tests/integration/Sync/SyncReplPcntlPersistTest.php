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
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\PcntlRunnerTrait;

/**
 * refreshAndPersist under the PCNTL runner, with the SQLite-backed PDO storage supplying the cross-process journal.
 */
#[Group('runner-twin-pcntl')]
final class SyncReplPcntlPersistTest extends SyncReplPersistTestCase
{
    use PcntlRunnerTrait;

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();

        static::initSharedServer(
            'ldap-server',
            'tcp',
            static::persistServerArgs(),
        );
    }

    public static function tearDownAfterClass(): void
    {
        parent::tearDownAfterClass();
        static::tearDownSharedServer();
    }
}
