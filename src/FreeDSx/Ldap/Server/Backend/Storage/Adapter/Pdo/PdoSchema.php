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
 * The PDO storage schema for one dialect, to apply to a database or export as SQL with a substring index.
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

    private const SUBSTRING_INDEX_SETTING = 'substring_index';

    private const READ_SETTING_SQL = 'SELECT value FROM ldap_storage_settings WHERE name = ?';

    private const WRITE_SETTING_SQL = 'REPLACE INTO ldap_storage_settings (name, value) VALUES (?, ?)';

    private const SEED_SETTING_SQL = "INSERT INTO ldap_storage_settings (name, value) SELECT '%1\$s', '%2\$s' "
        . "WHERE NOT EXISTS (SELECT 1 FROM ldap_storage_settings WHERE name = '%1\$s')";

    public function __construct(
        private PdoSchemaDialectInterface $dialect,
        private PdoErrorFactory $errors,
    ) {}

    /**
     * Creates whatever the database lacks and refreshes what the substring index recreates, leaving stored data untouched.
     *
     * @param list<string> $retirements Statements removing what other substring indexes left behind.
     */
    public function apply(
        PDO $pdo,
        SubstringIndexInterface $substringIndex = new NoSubstringIndex(),
        array $retirements = [],
    ): void {
        $this->dialect->applySchema(
            $pdo,
            [
                ...$this->dialect->schemaStatements(),
                ...$substringIndex->schemaStatements($this->dialect),
                ...$retirements,
            ],
        );

        $this->stampVersion($pdo);
    }

    /**
     * The name of the substring index the database records, or null when it records none.
     */
    public function recordedSubstringIndex(PDO $pdo): ?string
    {
        try {
            $statement = $pdo->prepare(self::READ_SETTING_SQL);
            $statement->execute([self::SUBSTRING_INDEX_SETTING]);
        } catch (PDOException $e) {
            if ($this->errors->of($e)->isMissingTable('ldap_storage_settings')) {
                return null;
            }

            throw $e;
        }

        $value = $statement->fetchColumn();

        return is_string($value) ? $value : null;
    }

    public function recordSubstringIndex(
        PDO $pdo,
        SubstringIndexInterface $substringIndex,
    ): void {
        $statement = $pdo->prepare(self::WRITE_SETTING_SQL);
        $statement->execute([
            self::SUBSTRING_INDEX_SETTING,
            $substringIndex->name(),
        ]);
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
     * The same schema apply() creates as a runnable SQL script recording its substring index where none is recorded, to export or feed to a migration tool.
     */
    public function ddl(SubstringIndexInterface $substringIndex = new NoSubstringIndex()): string
    {
        $statements = [
            ...$substringIndex->schemaStatements($this->dialect),
            sprintf(
                self::SEED_SETTING_SQL,
                self::SUBSTRING_INDEX_SETTING,
                str_replace(
                    "'",
                    "''",
                    $substringIndex->name(),
                ),
            ),
        ];

        return rtrim($this->dialect->schemaSql())
            . "\n\n"
            . implode(
                ";\n\n",
                $statements,
            )
            . ";\n";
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
