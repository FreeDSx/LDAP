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

use Tests\Integration\FreeDSx\Ldap\Configuration\DirectorySettingsTestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\MysqlDatabaseTrait;

/**
 * A forked client process shares the parent's database session, and a reload must not read on one it inherited.
 */
final class DirectorySettingsPcntlMysqlTest extends DirectorySettingsTestCase
{
    use MysqlDatabaseTrait;

    public function setUp(): void
    {
        $this->requirePcntl();

        parent::setUp();
    }

    protected function serverArgs(): array
    {
        return [
            '--runner=pcntl',
            '--storage=mysql',
            '--mysql-dsn=' . $this->database->dsn(),
        ];
    }
}
