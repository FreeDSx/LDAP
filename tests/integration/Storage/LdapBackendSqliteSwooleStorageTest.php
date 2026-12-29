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

namespace Tests\Integration\FreeDSx\Ldap\Storage;

use PHPUnit\Framework\Attributes\Group;
use Tests\Integration\FreeDSx\Ldap\Storage\Concern\BrokenDatabaseTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Storage\Concern\LinkedReferenceTestsTrait;

/**
 * Runs the storage suite against SQLite on the Swoole runner.
 */
#[Group('runner-twin-swoole')]
final class LdapBackendSqliteSwooleStorageTest extends LdapBackendStorageTestCase
{
    use BrokenDatabaseTestsTrait;
    use LinkedReferenceTestsTrait;

    public static function setUpBeforeClass(): void
    {
        // Intentionally skips the parent, which would start the in-memory PCNTL server.
        if (!extension_loaded('swoole')) {
            return;
        }

        static::initSharedServer(
            'ldap-backend-storage',
            'tcp',
            static::storageExtraArgs(),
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

    protected static function storageExtraArgs(): array
    {
        return [...parent::storageExtraArgs(), '--storage=sqlite', '--runner=swoole'];
    }

    protected static function sortsPastTheSigned64BitLimits(): bool
    {
        return false;
    }
}
