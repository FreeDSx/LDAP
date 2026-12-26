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
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;

final class SubstringIndexChangeTest extends SubstringIndexChangeTestCase
{
    private ThrowawaySqliteDatabase $database;

    protected function setUp(): void
    {
        $this->database = ThrowawaySqliteDatabase::create();
    }

    protected function tearDown(): void
    {
        $this->database->drop();
    }

    public static function switchProvider(): iterable
    {
        yield 'none to trigram to fts5 to none' => [
            SubstringIndexMode::None,
            [
                SubstringIndexMode::Trigram,
                SubstringIndexMode::Fts5,
                SubstringIndexMode::None,
            ],
        ];
        yield 'fts5 to trigram and back' => [
            SubstringIndexMode::Fts5,
            [
                SubstringIndexMode::Trigram,
                SubstringIndexMode::Fts5,
            ],
        ];
    }

    protected function storage(): PdoConfig
    {
        return $this->database->config();
    }

    protected function connection(): PDO
    {
        return $this->database->connect();
    }
}
