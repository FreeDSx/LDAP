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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Process;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\ConnectionSettings;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\QueryException;
use FreeDSx\Ldap\Server\System\Php\PhpIni;
use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use PDO;
use Pdo\Mysql;
use PDOException;
use PDOStatement;

use function array_shift;
use function count;
use function sprintf;
use function strlen;

/**
 * The database connection of a query worker, opened by the first statement that needs it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class WorkerDatabase
{
    private const MAX_STATEMENTS = 128;

    /**
     * The bytes of all kept queries and their values (128 KiB), for each of which MySQL holds a few hundred of its own.
     */
    private const MAX_KEPT_SIZE = 131_072;

    private ?ConnectionSettings $settings = null;

    private ?PDO $connection = null;

    /**
     * @var array<string, array{PDOStatement, int}> Each with its size, by query, the most recently used last.
     */
    private array $statements = [];

    private int $keptSize = 0;

    public function __construct(
        private readonly PhpRuntime $php = new PhpRuntime(),
        private readonly PhpIni $ini = new PhpIni(),
    ) {}

    public function configure(ConnectionSettings $settings): void
    {
        $this->settings = $settings;
    }

    /**
     * @throws PDOException
     */
    public function connection(): PDO
    {
        return $this->connection ??= $this->connect();
    }

    public function disconnect(): void
    {
        $this->statements = [];
        $this->keptSize = 0;
        $this->connection = null;
    }

    public function isInTransaction(): bool
    {
        if ($this->connection === null) {
            return false;
        }

        // Before PHP 8.4 the driver for SQLite does not know of a transaction that a command began.
        return self::isSqlite($this->connection)
            ? !(new SqliteDialect())->isOutsideTransaction($this->connection)
            : $this->connection->inTransaction();
    }

    /**
     * Takes out the statement for the query, prepared unless it was kept.
     *
     * @throws PDOException
     */
    public function prepare(string $query): PDOStatement
    {
        if (!isset($this->statements[$query])) {
            return $this->connection()->prepare($query);
        }

        [$statement, $size] = $this->statements[$query];
        unset($this->statements[$query]);
        $this->keptSize -= $size;

        return $statement;
    }

    /**
     * Keeps the statement for the next run of the query, unless it is a large one.
     *
     * @param int $valueSize The bytes of the values bound to it.
     */
    public function keep(
        string $query,
        PDOStatement $statement,
        int $valueSize,
    ): void {
        $size = strlen($query) + $valueSize;
        if ($size > self::MAX_KEPT_SIZE) {
            return;
        }

        $this->statements[$query] = [
            $statement,
            $size,
        ];
        $this->keptSize += $size;

        while (count($this->statements) > self::MAX_STATEMENTS || $this->keptSize > self::MAX_KEPT_SIZE) {
            $oldest = array_shift($this->statements);
            $this->keptSize -= $oldest[1] ?? 0;
        }
    }

    /**
     * @throws QueryException when the database cannot be reached or refuses the connection.
     */
    private function connect(): PDO
    {
        if ($this->settings === null) {
            throw new QueryException(
                'The query worker was not told which database to connect to.',
                [QueryException::NOT_CONNECTED],
            );
        }

        try {
            return $this->withoutBuffer($this->settings->open(
                $this->php,
                $this->ini,
            ));
        } catch (PDOException $e) {
            throw new QueryException(
                sprintf(
                    'Could not connect to the database: %s',
                    $e->getMessage(),
                ),
                [
                    QueryException::NOT_CONNECTED,
                    $e->errorInfo[1] ?? null,
                    $e->errorInfo[2] ?? null,
                ],
                $e,
            );
        }
    }

    /**
     * The MySQL driver would otherwise hold a whole result in memory.
     */
    private function withoutBuffer(PDO $connection): PDO
    {
        if (!self::isSqlite($connection)) {
            $connection->setAttribute(
                $this->php->hasPdoDriverClasses()
                    ? Mysql::ATTR_USE_BUFFERED_QUERY
                    : PDO::MYSQL_ATTR_USE_BUFFERED_QUERY,
                false,
            );
        }

        return $connection;
    }

    private static function isSqlite(PDO $connection): bool
    {
        return $connection->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite';
    }
}
