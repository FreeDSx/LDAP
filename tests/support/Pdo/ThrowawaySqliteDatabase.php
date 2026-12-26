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
use PDO;

use function file_exists;
use function gc_collect_cycles;
use function sys_get_temp_dir;
use function tempnam;
use function unlink;

/**
 * A SQLite database file of its own, for a test that must not share one.
 */
final readonly class ThrowawaySqliteDatabase
{
    private function __construct(public string $path) {}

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
     * Opens the file directly, beside whatever storage is using it.
     */
    public function connect(): PDO
    {
        return new PDO('sqlite:' . $this->path);
    }

    /**
     * Removes the file and those SQLite keeps beside it, which a finished test can hold open until it is collected.
     */
    public function drop(): void
    {
        gc_collect_cycles();

        foreach (['', '-wal', '-shm'] as $suffix) {
            if (file_exists($this->path . $suffix)) {
                unlink($this->path . $suffix);
            }
        }
    }
}
