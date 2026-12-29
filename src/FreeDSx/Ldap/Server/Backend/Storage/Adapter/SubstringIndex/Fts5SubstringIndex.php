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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex;

use FreeDSx\Ldap\Schema\Text;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoSchemaDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\DriverErrorInfo;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\SqliteError;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterShape;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageResourceExhaustedException;
use PDO;
use PDOException;

/**
 * Native SQLite substring index using an FTS5 trigram virtual table synced from the value sidecar by triggers.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class Fts5SubstringIndex implements SubstringIndexInterface
{
    /**
     * @var list<string>
     */
    public const DEFAULT_ATTRIBUTES = [
        'cn',
        'sn',
        'givenName',
        'displayName',
        'uid',
        'mail',
        'ou',
    ];

    private const MIN_TERM_LENGTH = 3;

    // An index holding its own copy of each value treats removing a row it never received as a no-op, not corruption.
    private const VTABLE_SQL = <<<SQL
        CREATE VIRTUAL TABLE IF NOT EXISTS entry_attribute_fts USING fts5(
            value_original,
            tokenize = 'trigram'
        )
        SQL;

    private const DROP_INSERT_TRIGGER_SQL = 'DROP TRIGGER IF EXISTS entry_attribute_fts_ai';

    private const DROP_DELETE_TRIGGER_SQL = 'DROP TRIGGER IF EXISTS entry_attribute_fts_ad';

    private const DROP_VTABLE_SQL = 'DROP TABLE IF EXISTS entry_attribute_fts';

    private const CLEAR_SQL = 'DELETE FROM entry_attribute_fts';

    // Replaces a row left behind under a reused rowid, which a plain insert would refuse.
    private const INSERT_TRIGGER_SQL = <<<SQL
        CREATE TRIGGER entry_attribute_fts_ai AFTER INSERT ON entry_attribute_values
            WHEN new.attr_name_lower IN (%s)
        BEGIN
            INSERT OR REPLACE INTO entry_attribute_fts(rowid, value_original) VALUES (new.rowid, new.value_original);
        END
        SQL;

    private const DELETE_TRIGGER_SQL = <<<SQL
        CREATE TRIGGER entry_attribute_fts_ad AFTER DELETE ON entry_attribute_values
            WHEN old.attr_name_lower IN (%s)
        BEGIN
            DELETE FROM entry_attribute_fts WHERE rowid = old.rowid;
        END
        SQL;

    private const MATCH_SQL = <<<SQL
        entry_id IN (
            SELECT s.owner_entry_id FROM entry_attribute_values s
            WHERE %ss.attr_name_lower = ?
              AND s.rowid IN (SELECT rowid FROM entry_attribute_fts WHERE entry_attribute_fts MATCH ?)
        )
        SQL;

    private static ?bool $supported = null;

    /**
     * @var array<string, true> Indexed attribute names, lowercased.
     */
    private readonly array $attributes;

    /**
     * @param list<string> $attributes
     */
    public function __construct(array $attributes = self::DEFAULT_ATTRIBUTES)
    {
        $set = [];
        foreach ($attributes as $attribute) {
            $set[strtolower($attribute)] = true;
        }

        $this->attributes = $set;
    }

    /**
     * Whether this SQLite build has FTS5 with the trigram tokenizer (compile-time, so a throwaway probe suffices).
     */
    public static function isSupported(): bool
    {
        if (self::$supported !== null) {
            return self::$supported;
        }

        if (!extension_loaded('pdo_sqlite')) {
            return self::$supported = false;
        }

        try {
            $pdo = new PDO('sqlite::memory:');
            $pdo->exec("CREATE VIRTUAL TABLE probe USING fts5(x, tokenize = 'trigram')");

            return self::$supported = true;
        } catch (PDOException $e) {
            $error = new SqliteError(DriverErrorInfo::of($e));
            if ($error->isResourceExhausted()) {
                throw new StorageResourceExhaustedException($e);
            }

            if ($error->isFts5TrigramUnsupported()) {
                return self::$supported = false;
            }

            throw $e;
        }
    }

    public function name(): string
    {
        return 'fts5';
    }

    public function detachStatements(): array
    {
        return [
            self::DROP_INSERT_TRIGGER_SQL,
            self::DROP_DELETE_TRIGGER_SQL,
        ];
    }

    /**
     * A build that cannot create the table may not be able to drop it either, which then stays behind unused.
     */
    public function dropStatements(): array
    {
        if (!self::isSupported()) {
            return $this->detachStatements();
        }

        return [
            ...$this->detachStatements(),
            self::DROP_VTABLE_SQL,
        ];
    }

    public function clearStatements(): array
    {
        return [self::CLEAR_SQL];
    }

    /**
     * Recreates the triggers on every apply, keeping them to the attributes this build indexes.
     */
    public function schemaStatements(PdoSchemaDialectInterface $dialect): array
    {
        if ($this->attributes === []) {
            return [];
        }

        $scope = implode(
            ', ',
            array_map(
                static fn(string $attribute): string => "'" . str_replace("'", "''", $attribute) . "'",
                array_keys($this->attributes),
            ),
        );

        return [
            self::VTABLE_SQL,
            self::DROP_INSERT_TRIGGER_SQL,
            self::DROP_DELETE_TRIGGER_SQL,
            sprintf(self::INSERT_TRIGGER_SQL, $scope),
            sprintf(self::DELETE_TRIGGER_SQL, $scope),
        ];
    }

    public function indexes(string $attributeLower): bool
    {
        return isset($this->attributes[$attributeLower]);
    }

    /**
     * The triggers copy the sidecar row's prepared value into the FTS table, and only for the attributes in scope.
     */
    public function readsOriginalValue(string $attributeLower): bool
    {
        return $this->indexes($attributeLower);
    }

    public function maintain(
        int $entryId,
        int $namingContextId,
        array $values,
        callable $execute,
    ): void {
        // The sync triggers index/de-index off the sidecar rows the entry writer already writes; nothing to do per entry.
    }

    public function writeNew(
        int $entryId,
        int $namingContextId,
        array $values,
        callable $execute,
    ): void {}

    /**
     * Scopes only the join back to the values, as an FTS match cannot be split by naming context.
     */
    public function buildSubstringPredicate(
        string $attributeLower,
        array $fragments,
        ?int $namingContextId,
    ): ?SqlFilterResult {
        if (!isset($this->attributes[$attributeLower])) {
            return null;
        }

        $terms = [];
        foreach ($fragments as $fragment) {
            if (!Text::isUtf8($fragment) || mb_strlen($fragment, 'UTF-8') < self::MIN_TERM_LENGTH) {
                continue;
            }

            $terms[] = '"' . str_replace('"', '""', $fragment) . '"';
        }

        if ($terms === []) {
            return null;
        }

        return new SqlFilterResult(
            sprintf(
                self::MATCH_SQL,
                $namingContextId === null ? '' : "s.naming_context_id = $namingContextId AND ",
            ),
            [$attributeLower, implode(' AND ', $terms)],
            isExact: false,
            shape: FilterShape::uncounted(),
        );
    }
}
