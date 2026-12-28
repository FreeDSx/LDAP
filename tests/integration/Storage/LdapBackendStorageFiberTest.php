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
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\AnyPlatformRunnerTrait;
use Tests\Integration\FreeDSx\Ldap\Storage\Concern\LinkedValueAsWrittenTestsTrait;

/**
 * Runs the storage suite against in-memory storage on the fiber runner.
 */
#[Group('runner-twin-fiber')]
final class LdapBackendStorageFiberTest extends LdapBackendStorageTestCase
{
    use AnyPlatformRunnerTrait;
    use LinkedValueAsWrittenTestsTrait;

    public static function setUpBeforeClass(): void
    {
        // Intentionally skips the parent to not start its in-memory PCNTL server.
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

    protected static function storageExtraArgs(): array
    {
        return [...parent::storageExtraArgs(), '--storage=memory', '--runner=fiber'];
    }

    protected static function countsVlvLists(): bool
    {
        return false;
    }
}
