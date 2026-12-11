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

use PDO;

/**
 * Reads attribute sidecar and FTS5 rows directly from a SQLite connection.
 *
 * @mixin \PHPUnit\Framework\TestCase
 */
trait SqliteSidecarTrait
{
    /**
     * @return list<string>
     */
    private function sidecarOriginals(
        PDO $pdo,
        string $attribute,
    ): array {
        $statement = $pdo->prepare(
            'SELECT value_original FROM entry_attribute_values WHERE attr_name_lower = ? ORDER BY value_original',
        );
        self::assertNotFalse($statement);
        $statement->execute([$attribute]);
        $values = [];

        foreach ($statement->fetchAll(PDO::FETCH_COLUMN) as $value) {
            self::assertIsString($value);
            $values[] = $value;
        }

        return $values;
    }

    private function ftsMatchCount(
        PDO $pdo,
        string $needle,
    ): int {
        $statement = $pdo->prepare('SELECT COUNT(*) FROM entry_attribute_fts WHERE entry_attribute_fts MATCH ?');
        self::assertNotFalse($statement);
        $statement->execute(['"' . $needle . '"']);
        $count = $statement->fetchColumn();
        self::assertIsNumeric($count);

        return (int) $count;
    }
}
