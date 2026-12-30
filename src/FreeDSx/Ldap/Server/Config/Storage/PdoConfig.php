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

namespace FreeDSx\Ldap\Server\Config\Storage;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use SensitiveParameter;

/**
 * Full connection + options for the PDO storage; build one with forSqlite()/forMysql() and tune it with the setters.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class PdoConfig implements StorageConfigInterface
{
    /**
     * @var array<int, mixed>
     */
    private array $pdoOptions;

    private bool $serializeSwooleWrites;

    private bool $initializeSchema = true;

    private SubstringIndexMode $substringIndexMode = SubstringIndexMode::Auto;

    /**
     * @var positive-int|null
     */
    private ?int $sqliteHeapLimit = null;

    /**
     * @var non-negative-int
     */
    private int $sqliteBusyTimeout = 5000;

    /**
     * @var non-negative-int
     */
    private int $sqliteMmapSize = 268435456;

    private bool $sqliteDurableCommits = true;

    /**
     * @var int<3, max>|null
     */
    private ?int $mysqlReadTimeout = 15;

    private function __construct(
        private readonly PdoDriver $driver,
        private string $dsn,
        private ?string $username = null,
        #[SensitiveParameter]
        private ?string $password = null,
    ) {
        $this->pdoOptions = $driver->defaultPdoOptions();
        $this->serializeSwooleWrites = $driver->serializesWrites();
    }

    public static function forSqlite(string $path): self
    {
        return new self(
            PdoDriver::Sqlite,
            'sqlite:' . $path,
        );
    }

    public static function forMysql(
        string $dsn,
        #[SensitiveParameter]
        string $username,
        #[SensitiveParameter]
        string $password,
    ): self {
        return new self(
            PdoDriver::Mysql,
            $dsn,
            $username,
            $password,
        );
    }

    /**
     * The database engine; it selects the dialect, filter translator and driver extension.
     */
    public function getDriver(): PdoDriver
    {
        return $this->driver;
    }

    public function getDsn(): string
    {
        return $this->dsn;
    }

    public function setDsn(string $dsn): self
    {
        $this->dsn = $dsn;

        return $this;
    }

    public function getUsername(): ?string
    {
        return $this->username;
    }

    public function setUsername(?string $username): self
    {
        $this->username = $username;

        return $this;
    }

    public function getPassword(): ?string
    {
        return $this->password;
    }

    public function setPassword(
        #[SensitiveParameter]
        ?string $password,
    ): self {
        $this->password = $password;

        return $this;
    }

    /**
     * @return array<int, mixed>
     */
    public function getPdoOptions(): array
    {
        return $this->pdoOptions;
    }

    /**
     * @param array<int, mixed> $pdoOptions
     */
    public function setPdoOptions(array $pdoOptions): self
    {
        $this->pdoOptions = $pdoOptions;

        return $this;
    }

    public function getSerializeSwooleWrites(): bool
    {
        return $this->serializeSwooleWrites;
    }

    public function setSerializeSwooleWrites(bool $serializeSwooleWrites): self
    {
        $this->serializeSwooleWrites = $serializeSwooleWrites;

        return $this;
    }

    public function getInitializeSchema(): bool
    {
        return $this->initializeSchema;
    }

    public function setInitializeSchema(bool $initializeSchema): self
    {
        $this->initializeSchema = $initializeSchema;

        return $this;
    }

    public function getSubstringIndexMode(): SubstringIndexMode
    {
        return $this->substringIndexMode;
    }

    public function setSubstringIndexMode(SubstringIndexMode $substringIndexMode): self
    {
        $this->substringIndexMode = $substringIndexMode;

        return $this;
    }

    /**
     * @return positive-int|null
     */
    public function getSqliteHeapLimit(): ?int
    {
        return $this->sqliteHeapLimit;
    }

    /**
     * @param positive-int|null $bytes the native memory SQLite may hold in each process, or null to leave it as it is.
     * @throws InvalidArgumentException when a limit is below 1, or is set for a database other than SQLite
     */
    public function setSqliteHeapLimit(?int $bytes): self
    {
        if ($bytes !== null) {
            $this->assertSqlite('A heap limit');
        }
        if ($bytes !== null && $bytes <= 0) {
            throw new InvalidArgumentException('The SQLite heap limit must be a positive number of bytes.');
        }

        $this->sqliteHeapLimit = $bytes;

        return $this;
    }

    /**
     * @return non-negative-int
     */
    public function getSqliteBusyTimeout(): int
    {
        return $this->sqliteBusyTimeout;
    }

    /**
     * @param non-negative-int $milliseconds how long to wait on a lock before giving up, or 0 to give up at once.
     * @throws InvalidArgumentException when the timeout is negative, or is set for a database other than SQLite
     */
    public function setSqliteBusyTimeout(int $milliseconds): self
    {
        $this->assertSqlite('A busy timeout');
        if ($milliseconds < 0) {
            throw new InvalidArgumentException('The SQLite busy timeout cannot be negative.');
        }

        $this->sqliteBusyTimeout = $milliseconds;

        return $this;
    }

    /**
     * @return non-negative-int
     */
    public function getSqliteMmapSize(): int
    {
        return $this->sqliteMmapSize;
    }

    /**
     * @param non-negative-int $bytes how much of the database file each connection maps into memory, or 0 for none.
     * @throws InvalidArgumentException when the size is negative, or is set for a database other than SQLite
     */
    public function setSqliteMmapSize(int $bytes): self
    {
        $this->assertSqlite('A memory map size');
        if ($bytes < 0) {
            throw new InvalidArgumentException('The SQLite memory map size cannot be negative.');
        }

        $this->sqliteMmapSize = $bytes;

        return $this;
    }

    public function getSqliteDurableCommits(): bool
    {
        return $this->sqliteDurableCommits;
    }

    /**
     * Whether an acknowledged write also survives a power loss or OS crash, at the cost of a disk flush per commit.
     *
     * @throws InvalidArgumentException when it is set for a database other than SQLite
     */
    public function setSqliteDurableCommits(bool $durableCommits): self
    {
        $this->assertSqlite('Durable commits');

        $this->sqliteDurableCommits = $durableCommits;

        return $this;
    }

    /**
     * @return int<3, max>|null
     */
    public function getMysqlReadTimeout(): ?int
    {
        return $this->mysqlReadTimeout;
    }

    /**
     * @param int<3, max>|null $seconds how long to wait for the database to answer, or null to leave it to PHP.
     * @throws InvalidArgumentException when a timeout is below 3, or is set for a database other than MySQL
     */
    public function setMysqlReadTimeout(?int $seconds): self
    {
        $this->assertMysql('A read timeout');
        if ($seconds !== null && $seconds < 3) {
            throw new InvalidArgumentException('The MySQL read timeout must be at least 3 seconds.');
        }

        $this->mysqlReadTimeout = $seconds;

        return $this;
    }

    public function type(): StorageType
    {
        return StorageType::Pdo;
    }

    /**
     * An in-memory SQLite database, or the private file an empty path gets, belongs to the connection that opened it.
     */
    public function isMultiProcessSafe(): bool
    {
        if ($this->driver !== PdoDriver::Sqlite) {
            return StorageType::Pdo->isMultiProcessSafe();
        }

        $dsn = strtolower($this->dsn);

        return $dsn !== 'sqlite:'
            && !str_contains($dsn, ':memory:')
            && !str_contains($dsn, 'mode=memory')
            && !str_contains($dsn, 'vfs=memdb');
    }

    public function descriptorsPerConnection(): int
    {
        return $this->driver->descriptorsPerConnection();
    }

    /**
     * @throws InvalidArgumentException when the database is not SQLite
     */
    private function assertSqlite(string $setting): void
    {
        if ($this->driver === PdoDriver::Sqlite) {
            return;
        }

        throw new InvalidArgumentException(sprintf(
            '%s applies only to a SQLite database.',
            $setting,
        ));
    }

    /**
     * @throws InvalidArgumentException when the database is not MySQL
     */
    private function assertMysql(string $setting): void
    {
        if ($this->driver === PdoDriver::Mysql) {
            return;
        }

        throw new InvalidArgumentException(sprintf(
            '%s applies only to a MySQL database.',
            $setting,
        ));
    }
}
