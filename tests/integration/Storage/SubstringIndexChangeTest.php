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

use function file_exists;
use function sys_get_temp_dir;
use function tempnam;
use function unlink;

final class SubstringIndexChangeTest extends SubstringIndexChangeTestCase
{
    private string $path;

    protected function setUp(): void
    {
        $path = tempnam(
            sys_get_temp_dir(),
            'freedsx_substring_change_',
        );
        self::assertIsString($path);
        $this->path = $path;
        unlink($path);
    }

    protected function tearDown(): void
    {
        foreach (['', '-wal', '-shm'] as $suffix) {
            if (file_exists($this->path . $suffix)) {
                unlink($this->path . $suffix);
            }
        }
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
        return PdoConfig::forSqlite($this->path);
    }

    protected function connection(): PDO
    {
        $pdo = new PDO('sqlite:' . $this->path);
        $pdo->setAttribute(
            PDO::ATTR_ERRMODE,
            PDO::ERRMODE_EXCEPTION,
        );

        return $pdo;
    }
}
