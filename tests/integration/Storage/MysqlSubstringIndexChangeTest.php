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

use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;
use PDO;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawayMysqlDatabase;

final class MysqlSubstringIndexChangeTest extends SubstringIndexChangeTestCase
{
    private ThrowawayMysqlDatabase $database;

    protected function setUp(): void
    {
        $database = ThrowawayMysqlDatabase::create();

        if ($database === null) {
            self::markTestSkipped('MySQL is not available (set MYSQL_DSN and ensure the server is reachable).');
        }
        $this->database = $database;
    }

    protected function tearDown(): void
    {
        if (isset($this->database)) {
            $this->database->drop();
        }
    }

    public static function switchProvider(): iterable
    {
        yield 'none to trigram and back' => [
            SubstringIndexMode::None,
            [
                SubstringIndexMode::Trigram,
                SubstringIndexMode::None,
            ],
        ];
    }

    protected function storage(): PdoConfig
    {
        return $this->database->config();
    }

    protected function connection(): PDO
    {
        return $this->database->recordingConnection();
    }
}
