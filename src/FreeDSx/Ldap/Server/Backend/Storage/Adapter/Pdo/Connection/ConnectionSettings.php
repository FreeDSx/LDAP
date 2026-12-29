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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection;

use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use PDO;
use PDOException;
use SensitiveParameter;

/**
 * What each connection to the database is opened with, in this process or in one that runs queries for it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ConnectionSettings
{
    /**
     * @param array<array-key, mixed> $options
     * @param list<string> $statements Run on each new connection.
     */
    private function __construct(
        private string $dsn,
        private ?string $username,
        #[SensitiveParameter]
        private ?string $password,
        private array $options,
        private array $statements,
    ) {}

    public static function of(PdoConfig $config): self
    {
        return new self(
            $config->getDsn(),
            $config->getUsername(),
            $config->getPassword(),
            $config->getPdoOptions(),
            (new PdoSessionStatements($config))->all(),
        );
    }

    /**
     * @param array{string, ?string, ?string, array<array-key, mixed>, list<string>} $settings
     */
    public static function fromArray(#[SensitiveParameter] array $settings): self
    {
        return new self(...$settings);
    }

    /**
     * @return array{string, ?string, ?string, array<array-key, mixed>, list<string>}
     */
    public function toArray(): array
    {
        return [
            $this->dsn,
            $this->username,
            $this->password,
            $this->options,
            $this->statements,
        ];
    }

    /**
     * @throws PDOException
     */
    public function open(PhpRuntime $php): PDO
    {
        $arguments = [
            $this->dsn,
            $this->username,
            $this->password,
            $this->options,
        ];
        // PHP 8.5 deprecates what is special to a driver on any class but the driver's own.
        $pdo = $php->hasPdoDriverClasses()
            ? PDO::connect(...$arguments)
            : new PDO(...$arguments);

        // The storage depends on both, so neither is left to the configurable driver options.
        $pdo->setAttribute(
            PDO::ATTR_ERRMODE,
            PDO::ERRMODE_EXCEPTION,
        );
        $pdo->setAttribute(
            PDO::ATTR_DEFAULT_FETCH_MODE,
            PDO::FETCH_ASSOC,
        );

        foreach ($this->statements as $statement) {
            $pdo->exec($statement);
        }

        return $pdo;
    }
}
