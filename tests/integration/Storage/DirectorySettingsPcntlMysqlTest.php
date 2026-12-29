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
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawayMysqlDatabase;

/**
 * A forked client process shares the parent's database session, and a reload must not read on one it inherited.
 */
final class DirectorySettingsPcntlMysqlTest extends DirectorySettingsTestCase
{
    private ?ThrowawayMysqlDatabase $database = null;

    public function setUp(): void
    {
        $this->requirePcntl();
        $this->database = ThrowawayMysqlDatabase::create();

        if ($this->database === null) {
            self::markTestSkipped('MySQL is not available (set MYSQL_DSN and ensure the server is reachable).');
        }

        parent::setUp();
    }

    public function tearDown(): void
    {
        parent::tearDown();

        $this->database?->drop();
    }

    protected function serverArgs(): array
    {
        $database = $this->database;
        assert($database !== null);

        return [
            '--runner=pcntl',
            '--storage=mysql',
            '--mysql-dsn=' . $database->dsn(),
        ];
    }
}
