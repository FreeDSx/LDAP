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

namespace FreeDSx\Ldap\Server\Config;

use FreeDSx\Ldap\Server\Config\Storage\InMemoryStorageConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\StorageConfigInterface;
use SensitiveParameter;

/**
 * The directory database a server holds and where it is stored.
 *
 * @api
 */
final class DatabaseConfig
{
    public function __construct(private StorageConfigInterface $storageConfig) {}

    /**
     * A database in the SQLite file at the given path; pass a tuned PdoConfig::forSqlite() to the constructor instead.
     */
    public static function forSqlite(string $path): self
    {
        return new self(PdoConfig::forSqlite($path));
    }

    /**
     * A database on a MySQL or MariaDB server; pass a tuned PdoConfig::forMysql() to the constructor instead.
     */
    public static function forMysql(
        string $dsn,
        #[SensitiveParameter]
        string $username,
        #[SensitiveParameter]
        string $password,
    ): self {
        return new self(PdoConfig::forMysql(
            $dsn,
            $username,
            $password,
        ));
    }

    /**
     * A database held in the memory of the process that serves it.
     */
    public static function inMemory(): self
    {
        return new self(new InMemoryStorageConfig());
    }

    public function getStorageConfig(): StorageConfigInterface
    {
        return $this->storageConfig;
    }

    public function setStorageConfig(StorageConfigInterface $storageConfig): self
    {
        $this->storageConfig = $storageConfig;

        return $this;
    }
}
