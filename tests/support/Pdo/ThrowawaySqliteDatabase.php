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

namespace Tests\Support\FreeDSx\Ldap\Pdo;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;

use function file_exists;
use function sys_get_temp_dir;
use function tempnam;
use function unlink;

/**
 * A SQLite database file of its own, for a test that must not share one.
 */
final class ThrowawaySqliteDatabase
{
    private function __construct(private readonly string $path) {}

    public static function create(): self
    {
        $path = tempnam(
            sys_get_temp_dir(),
            'freedsx_',
        );

        if ($path === false) {
            throw new RuntimeException('Could not create a file for the SQLite database.');
        }

        return new self($path);
    }

    public function config(): PdoConfig
    {
        return PdoConfig::forSqlite($this->path);
    }

    /**
     * Removes the file along with those SQLite keeps beside it.
     */
    public function drop(): void
    {
        foreach (['', '-wal', '-shm'] as $suffix) {
            if (file_exists($this->path . $suffix)) {
                unlink($this->path . $suffix);
            }
        }
    }
}
