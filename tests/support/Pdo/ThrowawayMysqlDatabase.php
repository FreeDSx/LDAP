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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoSessionStatements;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use PDO;
use PDOException;
use PHPUnit\Framework\Assert;

use function array_replace;
use function bin2hex;
use function extension_loaded;
use function gc_collect_cycles;
use function getenv;
use function preg_replace;
use function random_bytes;
use function rtrim;

/**
 * A database of its own on the MySQL server that MYSQL_DSN names, for a test that must not share one.
 */
final class ThrowawayMysqlDatabase
{
    private function __construct(
        private readonly PDO $server,
        private readonly string $name,
        private readonly string $dsn,
        private readonly string $user,
        private readonly string $password,
    ) {}

    /**
     * Skips the running test when MYSQL_DSN names no reachable server.
     */
    public static function skipWithoutServer(): void
    {
        self::connectOrSkip();
    }

    /**
     * Creates the database, or skips the running test when MYSQL_DSN names no reachable server.
     */
    public static function createOrSkip(): self
    {
        $server = self::connectOrSkip();
        $serverDsn = self::serverDsn();
        $name = 'freedsx_' . bin2hex(random_bytes(6));
        $server->exec("CREATE DATABASE `{$name}`");

        return new self(
            $server,
            $name,
            "{$serverDsn};dbname={$name}",
            self::serverUser(),
            self::serverPassword(),
        );
    }

    public function dsn(): string
    {
        return $this->dsn;
    }

    public function config(): PdoConfig
    {
        return PdoConfig::forMysql(
            $this->dsn,
            $this->user,
            $this->password,
        );
    }

    /**
     * A connection to the database that records each statement it runs.
     */
    public function recordingConnection(): RecordingPdo
    {
        $config = $this->config();
        $pdo = new RecordingPdo(
            $this->dsn,
            $this->user,
            $this->password,
            array_replace(
                $config->getPdoOptions(),
                [
                    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                ],
            ),
        );

        foreach ((new PdoSessionStatements($config))->all() as $statement) {
            $pdo->exec($statement);
        }

        return $pdo;
    }

    /**
     * Drops the database, first collecting the containers of finished tests, as each holds its connection until then.
     */
    public function drop(): void
    {
        gc_collect_cycles();
        $this->server->exec("DROP DATABASE IF EXISTS `{$this->name}`");
    }

    private static function connectOrSkip(): PDO
    {
        return self::connect() ?? Assert::markTestSkipped(
            'MySQL is not available (set MYSQL_DSN and ensure the server is reachable).',
        );
    }

    private static function connect(): ?PDO
    {
        $serverDsn = self::serverDsn();

        if (!extension_loaded('pdo_mysql') || $serverDsn === '') {
            return null;
        }

        try {
            return new PDO(
                $serverDsn,
                self::serverUser(),
                self::serverPassword(),
                [
                    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                    PDO::ATTR_TIMEOUT => 2,
                ],
            );
        } catch (PDOException) {
            return null;
        }
    }

    private static function serverDsn(): string
    {
        return self::withoutDatabase(getenv('MYSQL_DSN') ?: '');
    }

    private static function serverUser(): string
    {
        return getenv('MYSQL_USER') ?: 'root';
    }

    private static function serverPassword(): string
    {
        return getenv('MYSQL_PASSWORD') ?: 'root';
    }

    /**
     * The DSN with no default database, which keeps the connection apart from whatever another test does to that one.
     */
    private static function withoutDatabase(string $dsn): string
    {
        return rtrim(
            (string) preg_replace(
                '/(?<=[:;])dbname=[^;]*;?/',
                '',
                $dsn,
            ),
            ';',
        );
    }
}
