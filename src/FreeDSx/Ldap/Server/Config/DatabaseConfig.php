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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\Storage\InMemoryStorageConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\StorageConfigInterface;
use SensitiveParameter;

use function sprintf;

/**
 * The directory database a server holds and where it is stored.
 *
 * @api
 */
final class DatabaseConfig
{
    /**
     * @var list<Dn>
     */
    private array $namingContexts = [];

    /**
     * @param list<Dn|string> $namingContexts The suffixes of the naming contexts the database holds.
     * @throws InvalidArgumentException when a naming context cannot be declared
     */
    public function __construct(
        private StorageConfigInterface $storageConfig,
        array $namingContexts,
    ) {
        $this->setNamingContexts($namingContexts);
    }

    public function __clone()
    {
        $this->storageConfig = clone $this->storageConfig;
    }

    /**
     * A database in the SQLite file at the given path; pass a tuned PdoConfig::forSqlite() to the constructor instead.
     *
     * @param list<Dn|string> $namingContexts
     * @throws InvalidArgumentException when a naming context cannot be declared
     */
    public static function forSqlite(
        string $path,
        array $namingContexts,
    ): self {
        return new self(
            PdoConfig::forSqlite($path),
            $namingContexts,
        );
    }

    /**
     * A database on a MySQL or MariaDB server; pass a tuned PdoConfig::forMysql() to the constructor instead.
     *
     * @param list<Dn|string> $namingContexts
     * @throws InvalidArgumentException when a naming context cannot be declared
     */
    public static function forMysql(
        string $dsn,
        #[SensitiveParameter]
        string $username,
        #[SensitiveParameter]
        string $password,
        array $namingContexts,
    ): self {
        return new self(
            PdoConfig::forMysql(
                $dsn,
                $username,
                $password,
            ),
            $namingContexts,
        );
    }

    /**
     * A database held in the memory of the process that serves it.
     *
     * @param list<Dn|string> $namingContexts
     * @throws InvalidArgumentException when a naming context cannot be declared
     */
    public static function inMemory(array $namingContexts): self
    {
        return new self(
            new InMemoryStorageConfig(),
            $namingContexts,
        );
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

    /**
     * The suffixes of the naming contexts the database holds, as declared.
     *
     * @return list<Dn>
     */
    public function getNamingContexts(): array
    {
        return $this->namingContexts;
    }

    /**
     * Replaces the naming contexts the database holds; a reload cannot change them.
     *
     * @param list<Dn|string> $namingContexts
     * @throws InvalidArgumentException when none is given, or one is not a DN, is the root DSE, or overlaps another
     */
    public function setNamingContexts(array $namingContexts): self
    {
        if ($namingContexts === []) {
            throw new InvalidArgumentException('A database must declare at least one naming context.');
        }
        $declared = [];

        foreach ($namingContexts as $suffix) {
            $dn = $suffix instanceof Dn
                ? $suffix
                : new Dn($suffix);
            self::assertDeclarable(
                $dn,
                $declared,
            );
            $declared[] = $dn;
        }
        $this->namingContexts = $declared;

        return $this;
    }

    /**
     * Each entry must fall in exactly one naming context, and no suffix may contain another.
     *
     * @param list<Dn> $declared
     * @throws InvalidArgumentException
     */
    private static function assertDeclarable(
        Dn $suffix,
        array $declared,
    ): void {
        if (!Dn::isValid($suffix)) {
            throw new InvalidArgumentException(sprintf(
                'The naming context "%s" is not a valid DN.',
                $suffix->toString(),
            ));
        }
        if ($suffix->normalizedString() === '') {
            throw new InvalidArgumentException('The root DSE cannot be declared as a naming context.');
        }

        foreach ($declared as $other) {
            if (!$suffix->isDescendantOf($other) && !$other->isDescendantOf($suffix)) {
                continue;
            }

            throw new InvalidArgumentException(sprintf(
                'The naming context "%s" overlaps "%s".',
                $suffix->toString(),
                $other->toString(),
            ));
        }
    }
}
