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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql;

use FreeDSx\Ldap\Resources;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SchemaFile;
use PDO;

/**
 * Loads a dialect's baseline schema from its shipped .sql resource file and applies schema statements.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
trait PdoSchemaTrait
{
    private const BASELINE_SCHEMA = 'baseline';

    public function schemaSql(): string
    {
        return $this->schemaFile(self::BASELINE_SCHEMA)
            ->sql();
    }

    /**
     * @return list<string>
     */
    public function schemaStatements(): array
    {
        return $this->schemaFile(self::BASELINE_SCHEMA)
            ->statements();
    }

    /**
     * @return list<string>
     */
    public function schemaStatementsNamed(string $name): array
    {
        return $this->schemaFile($name)
            ->statements();
    }

    /**
     * Each statement stands alone, as a database whose DDL commits implicitly would end any transaction around it.
     *
     * @param list<string> $statements
     */
    public function applySchema(
        PDO $pdo,
        array $statements,
    ): void {
        foreach ($statements as $statement) {
            $pdo->exec($statement);
        }
    }

    /**
     * The dialect's resource directory name under resources/pdo-schema.
     */
    abstract protected function schemaName(): string;

    private function schemaFile(string $name): SchemaFile
    {
        return new SchemaFile(Resources::path(
            'pdo-schema/' . $this->schemaName() . '/' . $name . '.sql',
        ));
    }
}
