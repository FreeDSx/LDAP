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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoSidecarDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\NoSubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeIndexForms;

/**
 * Keeps an entry's secondary indexes, the attribute-value sidecar and any substring index, in step with its row.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class EntryIndexWriter
{
    /**
     * Rows per sidecar statement, sized for five placeholders each under SQLite's 999-parameter build ceiling.
     */
    private const SIDECAR_ROWS_PER_STATEMENT = 199;

    public function __construct(
        private PdoSidecarDialectInterface $dialect,
        private PdoConnection $connection,
        private SidecarRows $sidecarRows,
        private AttributeIndexForms $indexForms,
        private SubstringIndexInterface $substringIndex = new NoSubstringIndex(),
    ) {}

    /**
     * Write every index row for a newly inserted entry without clearing nonexistent rows first.
     */
    public function writeNew(
        int $entryId,
        Entry $entry,
        int $namingContextId,
    ): void {
        $this->insert(
            $entryId,
            $namingContextId,
            $this->sidecarRows->forEntry($entry),
        );
        $this->writeNewSubstringIndex(
            $entryId,
            $entry,
            $namingContextId,
        );
    }

    /**
     * Replace every index row for an existing entry during an explicit rebuild.
     */
    public function rewrite(
        int $entryId,
        Entry $entry,
        int $namingContextId,
    ): void {
        $this->connection->execute(
            $this->dialect->querySidecarDelete(),
            [$entryId],
        );
        $this->insert(
            $entryId,
            $namingContextId,
            $this->sidecarRows->forEntry($entry),
        );
        $this->maintainSubstringIndex(
            $entryId,
            $entry,
            $namingContextId,
        );
    }

    /**
     * Touch only the index rows whose values differ from those of the currently stored entry.
     */
    public function update(
        int $entryId,
        Entry $entry,
        Entry $current,
        int $namingContextId,
    ): void {
        $delta = $this->sidecarRows->diff(
            $entry,
            $current,
        );

        if ($delta->isEmpty()) {
            return;
        }

        $this->deleteValues(
            $entryId,
            $delta->removed,
        );
        $this->insert(
            $entryId,
            $namingContextId,
            $delta->added,
        );

        if (!$this->indexCovers($delta->changedAttributes)) {
            return;
        }

        $this->maintainSubstringIndex(
            $entryId,
            $entry,
            $namingContextId,
        );
    }

    /**
     * Removes the named rows in one statement per chunk, in the order every writer builds them.
     *
     * @param list<array{string, string}> $values [attr_name_lower, value_lower] pairs
     */
    private function deleteValues(
        int $entryId,
        array $values,
    ): void {
        $chunks = array_chunk(
            $values,
            self::SIDECAR_ROWS_PER_STATEMENT,
        );
        foreach ($chunks as $chunk) {
            $pairs = [];

            foreach ($chunk as [$attrNameLower, $valueLower]) {
                $pairs[] = $attrNameLower;
                $pairs[] = $valueLower;
            }

            $this->connection->execute(
                $this->dialect->querySidecarDeleteValues(count($chunk)),
                [
                    $entryId,
                    ...$pairs,
                    ...$pairs,
                ],
            );
        }
    }

    /**
     * Inserts sidecar rows in chunks under SQLite's older 999-placeholder limit.
     *
     * @param list<array{string, string, string}> $rows [attr_name_lower, value_lower, value_original]
     */
    private function insert(
        int $entryId,
        int $namingContextId,
        array $rows,
    ): void {
        $chunks = array_chunk(
            $rows,
            self::SIDECAR_ROWS_PER_STATEMENT,
        );
        foreach ($chunks as $chunk) {
            $params = [];
            foreach ($chunk as [$attrNameLower, $valueLower, $valueOriginal]) {
                $params[] = $entryId;
                $params[] = $attrNameLower;
                $params[] = $valueLower;
                $params[] = $valueOriginal;
                $params[] = $namingContextId;
            }

            $this->connection->execute(
                $this->dialect->querySidecarInsert(count($chunk)),
                $params,
            );
        }
    }

    /**
     * @param list<string> $changed
     */
    private function indexCovers(array $changed): bool
    {
        foreach ($changed as $name) {
            if ($this->substringIndex->indexes($name)) {
                return true;
            }
        }

        return false;
    }

    private function writeNewSubstringIndex(
        int $entryId,
        Entry $entry,
        int $namingContextId,
    ): void {
        $this->substringIndex->writeNew(
            $entryId,
            $namingContextId,
            $this->substringValues($entry),
            $this->execute(...),
        );
    }

    private function maintainSubstringIndex(
        int $entryId,
        Entry $entry,
        int $namingContextId,
    ): void {
        $this->substringIndex->maintain(
            $entryId,
            $namingContextId,
            $this->substringValues($entry),
            $this->execute(...),
        );
    }

    /**
     * @param list<string|int> $params
     */
    private function execute(
        string $sql,
        array $params,
    ): void {
        $this->connection->execute(
            $sql,
            $params,
        );
    }

    /**
     * Each indexed attribute's values as its SUBSTR rule prepares them, which is the form a substring index keeps.
     *
     * @return array<string, list<string|null>>
     */
    private function substringValues(Entry $entry): array
    {
        $values = [];

        foreach ($entry->getAttributes() as $attribute) {
            $name = Attribute::normalizeName($attribute->getName());

            if (!$this->substringIndex->indexes($name)) {
                continue;
            }

            foreach ($attribute->getValues() as $value) {
                $values[$name][] = $this->indexForms->substringKey(
                    $name,
                    $value,
                );
            }
        }

        return $values;
    }
}
