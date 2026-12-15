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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoSchemaDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;

/**
 * A pluggable substring-search index for the PDO backend.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface SubstringIndexInterface
{
    /**
     * The name a database records for the index it uses.
     */
    public function name(): string;

    /**
     * DDL that stops this strategy maintaining its schema while leaving what it holds in place.
     *
     * @return list<string>
     */
    public function detachStatements(): array;

    /**
     * DDL that removes this strategy's schema from a database that no longer uses it.
     *
     * @return list<string>
     */
    public function dropStatements(): array;

    /**
     * Statements that empty this strategy's index before a rebuild refills it from every entry.
     *
     * @return list<string>
     */
    public function clearStatements(): array;

    /**
     * DDL that creates or refreshes this strategy's schema, applied after the baseline each time the schema is.
     *
     * @return list<string>
     */
    public function schemaStatements(PdoSchemaDialectInterface $dialect): array;

    /**
     * Whether this strategy indexes the attribute, so a write can skip re-indexing when none of its own changed.
     */
    public function indexes(string $attributeLower): bool;

    /**
     * Whether this strategy reads the sidecar's value_original for the attribute.
     */
    public function readsOriginalValue(string $attributeLower): bool;

    /**
     * Re-index one entry in its naming context, running each write through the executor in the caller's transaction.
     *
     * @param array<string, list<string|null>> $values Prepared values by lowercased attribute, null if the rule cannot.
     * @param callable(string $sql, list<string|int> $params): void $execute
     */
    public function maintain(
        int $entryId,
        int $namingContextId,
        array $values,
        callable $execute,
    ): void;

    /**
     * Index a newly inserted entry that holds no existing index rows to clear.
     *
     * @param array<string, list<string|null>> $values Prepared values by lowercased attribute, null if the rule cannot.
     * @param callable(string $sql, list<string|int> $params): void $execute
     */
    public function writeNew(
        int $entryId,
        int $namingContextId,
        array $values,
        callable $execute,
    ): void;

    /**
     * A WHERE fragment narrowing a substring filter's candidates within any context given, or null to decline.
     *
     * @param list<string> $fragments Each as the attribute's SUBSTR rule prepares an assertion fragment.
     */
    public function buildSubstringPredicate(
        string $attributeLower,
        array $fragments,
        ?int $namingContextId,
    ): ?SqlFilterResult;
}
