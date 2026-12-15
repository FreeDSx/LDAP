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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoSchemaDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\NoSubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\UnsupportedSchemaVersionException;
use PDO;
use PDOException;

/**
 * The PDO storage schema for one dialect and substring index, to apply to a database or export as SQL.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PdoSchema
{
    /**
     * The current schema revision shipped in resources/pdo-schema.
     */
    public const VERSION = 1;

    public function __construct(
        private PdoSchemaDialectInterface $dialect,
        private PdoErrorFactory $errors,
        private SubstringIndexInterface $substringIndex = new NoSubstringIndex(),
    ) {}

    /**
     * Creates whatever the database lacks and refreshes what the substring index recreates, leaving stored data untouched.
     */
    public function apply(PDO $pdo): void
    {
        $this->dialect->applySchema(
            $pdo,
            $this->statements(),
        );

        $this->stampVersion($pdo);
    }

    /**
     * Refuses a database stamped with a newer schema than this build understands, so an older server never writes to it.
     */
    public function assertCompatible(PDO $pdo): void
    {
        $stored = $this->storedVersion($pdo);

        if ($stored === null || $stored <= self::VERSION) {
            return;
        }

        throw new UnsupportedSchemaVersionException(sprintf(
            'The database schema is version %d, newer than this server supports (version %d).',
            $stored,
            self::VERSION,
        ));
    }

    /**
     * The same schema apply() creates as a runnable SQL script, to export to a file or feed to a migration tool.
     */
    public function ddl(): string
    {
        $indexStatements = $this->substringIndex->schemaStatements($this->dialect);
        $baseline = $this->dialect->schemaSql();

        if ($indexStatements === []) {
            return $baseline;
        }

        return rtrim($baseline)
            . "\n\n"
            . implode(";\n\n", $indexStatements)
            . ";\n";
    }

    /**
     * @return list<string>
     */
    private function statements(): array
    {
        return [
            ...$this->dialect->schemaStatements(),
            ...$this->substringIndex->schemaStatements($this->dialect),
        ];
    }

    /**
     * Records the schema the tables were created from, so a database states which revision it holds.
     */
    private function stampVersion(PDO $pdo): void
    {
        $statement = $pdo->prepare(<<<SQL
            INSERT INTO ldap_schema_version (id, version)
            SELECT 1, ?
            WHERE NOT EXISTS (SELECT 1 FROM ldap_schema_version WHERE id = 1)
            SQL);
        $statement->execute([self::VERSION]);
    }

    /**
     * The schema revision stamped in the database, or null when it is absent or predates versioning.
     */
    private function storedVersion(PDO $pdo): ?int
    {
        try {
            $statement = $pdo->query('SELECT version FROM ldap_schema_version WHERE id = 1');
        } catch (PDOException $e) {
            if ($this->errors->of($e)->isMissingTable('ldap_schema_version')) {
                return null;
            }

            throw $e;
        }

        if ($statement === false) {
            return null;
        }

        $version = $statement->fetchColumn();

        return $version === false ? null : (int) $version;
    }
}
