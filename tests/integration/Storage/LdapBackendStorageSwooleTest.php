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

use Tests\Integration\FreeDSx\Ldap\Runner\Concern\SwooleRunnerTrait;
use Tests\Integration\FreeDSx\Ldap\Storage\Concern\LinkedValueAsWrittenTestsTrait;

/**
 * Runs the full LdapBackendStorageTestCase suite against the SwooleServerRunner.
 *
 * Skipped automatically when the swoole extension is not loaded.
 */
final class LdapBackendStorageSwooleTest extends LdapBackendStorageTestCase
{
    use LinkedValueAsWrittenTestsTrait;
    use SwooleRunnerTrait;

    /**
     * In-memory storage is stated rather than inherited: Swoole shares one process, which is the only runner it is
     * sound on, and this is the suite's only coverage of that adapter over the wire.
     */
    protected static function storageExtraArgs(): array
    {
        return [...parent::storageExtraArgs(), '--storage=memory', ...self::runnerArgs()];
    }

    protected static function countsVlvLists(): bool
    {
        return false;
    }
}
