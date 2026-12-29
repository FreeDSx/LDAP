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

/**
 * Re-runs the backend storage suite against real MySQL on the fiber runner. Gated on MYSQL_DSN.
 */
#[Group('runner-twin-fiber-mysql')]
final class MysqlFiberLdapBackendStorageTest extends MysqlLdapBackendStorageTest
{
    protected static function storageExtraArgs(): array
    {
        return [...parent::storageExtraArgs(), '--runner=fiber'];
    }
}
