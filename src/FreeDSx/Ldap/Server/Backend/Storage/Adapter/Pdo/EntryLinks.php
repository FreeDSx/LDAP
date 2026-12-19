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

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoBacklinkReadDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoLinkReadDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\LinkKeys;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Link\LinkReader;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Statement\PdoColumnCastTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Statement\PooledStatement;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkedValueLookupInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Link\AskedLinks;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDescription;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkTarget;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use Generator;

use function array_chunk;
use function array_keys;
use function array_slice;
use function count;
use function is_array;
use function is_string;
use function min;
use function str_starts_with;
use function strlen;
use function strtolower;

/**
 * The values a linked attribute holds, kept as references to entries and resolved to their current DNs.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class EntryLinks implements LinkedValueLookupInterface
{
    use PdoColumnCastTrait;

    /**
     * Rows read before their links are fetched, so a page costs one statement rather than one per entry.
     */
    private const ENTRIES_PER_FETCH = 100;

    private const SMALL_BATCH = 50;

    /**
     * Only read ahead past a normal batch while the stored attributes fit in half a MiB.
     */
    private const BATCH_BYTES = 524_288;

    /**
     * @param LinkReader $forward Reads from the entry holding the values.
     * @param LinkReader $backward Reads from the entry they name.
     */
    public function __construct(
        private PdoLinkReadDialectInterface&PdoBacklinkReadDialectInterface $dialect,
        private PdoConnection $connection,
        private LinkedAttributes $declared,
        private LinkReader $forward,
        private LinkReader $backward,
        private bool $expandSparseBatches = false,
    ) {}

    /**
     * Which of the named values the entry links, answered without reading the rest of what it links.
     */
    public function heldLinkValues(
        Dn $owner,
        string $attribute,
        AskedLinks $asked,
    ): array {
        if ($asked->isEmpty()) {
            return [];
        }
        $held = [];

        $rows = $this->heldRows(
            $owner,
            $attribute,
            $asked->names(),
        );

        foreach ($rows as $row) {
            $value = $asked->valueOf(
                $this->stringColumn($row['lc_dn'] ?? null),
                $this->stringColumn($row['target_uid'] ?? null),
            );

            if ($value !== null) {
                $held[] = $value;
            }
        }

        return $held;
    }

    /**
     * One value the entry links, which is all that answering whether it holds the attribute takes.
     */
    public function anyLinkValue(
        Dn $owner,
        string $attribute,
    ): ?string {
        $patterns = LinkDescription::optionPatterns($attribute);
        $row = $this->valueRows(
            $owner,
            $attribute,
            $patterns,
            $this->dialect->queryAnyLinkValue(count($patterns)),
            $this->dialect->queryAnyBacklinkValue(),
        )->fetch();

        return is_array($row)
            ? $this->valueOf($row)
            : null;
    }

    /**
     * Every value the entry links, for a rule that any one of them may answer.
     */
    public function linkValues(
        Dn $owner,
        string $attribute,
    ): array {
        $values = [];
        $patterns = LinkDescription::optionPatterns($attribute);

        $rows = $this->valueRows(
            $owner,
            $attribute,
            $patterns,
            $this->dialect->queryLinkValues(count($patterns)),
            $this->dialect->queryBacklinkValues(),
        );
        foreach ($this->rowsOf($rows) as $row) {
            $values[] = $this->valueOf($row);
        }

        return $values;
    }

    /**
     * Whether a read pays for links: not when none are declared, nor when the projection names none of them.
     */
    public function hydrates(EntryProjection $projection): bool
    {
        $allowed = $projection->allowed();

        if ($this->declared->isEmpty() || $allowed === [] || $projection->linkCap === 0) {
            return false;
        }
        if ($allowed === null) {
            return true;
        }

        foreach ($this->declared->names() as $name) {
            if (isset($allowed[$name])) {
                return true;
            }
        }

        return $projection->backlinks !== [];
    }

    /**
     * One entry's links, keyed by the name each attribute is returned under.
     *
     * @return array<string, list<string>>
     */
    public function forEntry(
        int $entryId,
        EntryProjection $projection,
    ): array {
        $links = $this->forKeys(
            LinkKeys::span(
                $entryId,
                $entryId,
            ),
            $projection,
        )[$entryId] ?? [];

        return $projection->windows === []
            ? $links
            : $this->sliced($entryId, $projection, $links);
    }

    /**
     * Pairs each row with its links, reading them a chunk at a time so the caller holds no buffer of its own.
     *
     * @param iterable<int, mixed> $rows Rows as the driver returned them, narrowed here rather than by the caller.
     * @return Generator<int, array{mixed, array<string, list<string>>}>
     */
    public function hydrating(
        iterable $rows,
        EntryProjection $projection,
    ): Generator {
        $chunk = [];
        $size = self::ENTRIES_PER_FETCH;
        $bytes = 0;

        foreach ($rows as $row) {
            $chunk[] = $row;
            if ($size > self::ENTRIES_PER_FETCH && is_array($row) && is_string($row['attributes'] ?? null)) {
                $bytes += strlen($row['attributes']);
            }

            if ($this->canExtendBatch(count($chunk), $size, $bytes)) {
                continue;
            }
            $size = yield from $this->paired(
                $chunk,
                $projection,
            );
            $chunk = [];
            $bytes = 0;
        }

        yield from $this->paired(
            $chunk,
            $projection,
        );
    }

    private function canExtendBatch(
        int $entries,
        int $size,
        int $bytes,
    ): bool {
        return $entries < $size && ($bytes < self::BATCH_BYTES || $entries < self::ENTRIES_PER_FETCH);
    }

    /**
     * Keep unbounded reads, small caps, backlinks and slices on their usual batches.
     */
    private function batchLimit(EntryProjection $projection): int
    {
        $capAllowsResizing = $projection->linkCap !== null
            && $projection->linkCap >= LinkKeys::LARGE_BATCH;
        if (!$capAllowsResizing || $projection->backlinks !== [] || $projection->windows !== []) {
            return 0;
        }

        return $projection->linkCap;
    }

    private function readAheadLimit(int $limit): int
    {
        return min(
            $limit,
            EntryProjection::DEFAULT_LINK_CAP,
        );
    }

    /**
     * Estimate how many entries fit in one bounded link read at the observed number of values per entry.
     *
     * @param array<int, array<string, list<string>>> $links
     */
    private function nextBatchSize(
        int $size,
        array $links,
        int $limit,
    ): int {
        if ($limit === 0) {
            return self::ENTRIES_PER_FETCH;
        }
        $values = $this->valueCount($links);
        $budget = $limit * $size;
        $readAhead = $this->readAheadLimit($limit) * $size;

        return match (true) {
            $this->expandSparseBatches && $values * LinkKeys::LARGE_BATCH <= $readAhead => LinkKeys::LARGE_BATCH,
            $values * self::ENTRIES_PER_FETCH <= $budget => self::ENTRIES_PER_FETCH,
            $values * self::SMALL_BATCH <= $budget => self::SMALL_BATCH,
            default => self::ENTRIES_PER_FETCH,
        };
    }

    /**
     * A span also reads the links of entries between matches, which count towards the same limit.
     *
     * @param array<int, array<string, list<string>>> $links
     */
    private function valueCount(array $links): int
    {
        $count = 0;
        foreach ($links as $held) {
            foreach ($held as $values) {
                $count += count($values);
            }
        }

        return $count;
    }

    /**
     * @return array<int, array<string, list<string>>>
     */
    private function forKeys(
        LinkKeys $keys,
        EntryProjection $projection,
    ): array {
        $links = $this->forward->forKeys(
            $keys,
            $projection->linkCap,
        );
        if ($projection->backlinks === []) {
            return $links;
        }

        foreach ($this->backward->forKeys($keys, $projection->linkCap) as $entryId => $byName) {
            foreach ($byName as $name => $values) {
                $links[$entryId][$name] = $values;
            }
        }

        return $links;
    }

    /**
     * The attributes a slice was asked of, read again for the values it names rather than the ones held first.
     *
     * @param array<string, list<string>> $links
     *
     * @return array<string, list<string>>
     */
    private function sliced(
        int $entryId,
        EntryProjection $projection,
        array $links,
    ): array {
        // A slice is bounded even where the read itself is not, so nothing asks for a page and receives everything.
        $cap = $projection->linkCap ?? EntryProjection::DEFAULT_LINK_CAP;

        foreach ($projection->windows as $name => $window) {
            // Whatever the capped read returned for it stands for a different slice than the one asked for.
            $held = $this->rangedNames(
                $links,
                $name,
            );
            unset($links[$name], $links[$held]);

            $size = $window->size($cap);
            $reversed = $this->declared->linkedBy($name);
            $values = ($reversed === null ? $this->forward : $this->backward)->valuesOfSlice(
                $entryId,
                $reversed ?? $name,
                $window->first,
                $size,
            );
            $more = count($values) > $size;

            if ($more) {
                $values = array_slice($values, 0, $size);
            }

            if ($values === []) {
                continue;
            }

            $links[$window->nameFor(
                $this->declared->primaryName($name),
                count($values),
                $more,
            )] = $values;
        }

        return $links;
    }

    /**
     * @param array<string, list<string>> $links
     */
    private function rangedNames(
        array $links,
        string $name,
    ): string {
        foreach (array_keys($links) as $held) {
            $lower = strtolower((string) $held);

            // A description carrying a tagging option is an attribute of its own, not the one the slice was asked of.
            if ($lower === $name || str_starts_with($lower, $name . ';range=')) {
                return (string) $held;
            }
        }

        return $name;
    }

    /**
     * @param list<mixed> $chunk
     * @return Generator<int, array{mixed, array<string, list<string>>}, mixed, int>
     */
    private function paired(
        array $chunk,
        EntryProjection $projection,
    ): Generator {
        if ($chunk === []) {
            return self::ENTRIES_PER_FETCH;
        }

        $limit = $this->batchLimit($projection);
        $links = $this->forChunk(
            $chunk,
            $projection,
            $limit,
        );
        if ($links === null) {
            $parts = array_chunk(
                $chunk,
                self::ENTRIES_PER_FETCH,
            );
            foreach ($parts as $part) {
                yield from $this->paired(
                    $part,
                    $projection,
                );
            }

            return self::ENTRIES_PER_FETCH;
        }

        yield from $this->withLinks(
            $chunk,
            $links,
            $projection,
        );

        return $this->nextBatchSize(
            count($chunk),
            $links,
            $limit,
        );
    }

    /**
     * @param list<mixed> $chunk
     * @param array<int, array<string, list<string>>> $links
     * @return Generator<int, array{mixed, array<string, list<string>>}>
     */
    private function withLinks(
        array $chunk,
        array $links,
        EntryProjection $projection,
    ): Generator {
        foreach ($chunk as $row) {
            $entryId = $this->entryIdOf($row);
            $held = $links[$entryId] ?? [];

            yield [
                $row,
                // An entry linking nothing at all has no slice to take, which is most of what a subtree walks.
                $projection->windows === [] || $held === []
                    ? $held
                    : $this->sliced($entryId, $projection, $held),
            ];
        }
    }

    /**
     * A filter or a sort scatters a chunk's ids, so they are read by whichever keys cover them most cheaply.
     *
     * @param list<mixed> $chunk
     * @return array<int, array<string, list<string>>>|null
     */
    private function forChunk(
        array $chunk,
        EntryProjection $projection,
        int $limit,
    ): ?array {
        $ids = [];

        foreach ($chunk as $row) {
            $id = $this->entryIdOf($row);
            if ($id !== 0) {
                $ids[] = $id;
            }
        }

        if ($ids === []) {
            return [];
        }
        $keys = LinkKeys::covering($ids);

        // A sparse batch can be followed by large groups, so only grow when their links still fit in one read.
        if (count($chunk) > self::ENTRIES_PER_FETCH && $limit > 0) {
            return $this->forward->tryForKeys(
                $keys,
                $this->readAheadLimit($limit),
            );
        }

        return $this->forKeys(
            $keys,
            $projection,
        );
    }

    /**
     * @param list<string> $normalized
     *
     * @return Generator<int, array<array-key, mixed>>
     */
    private function heldRows(
        Dn $owner,
        string $attribute,
        array $normalized,
    ): Generator {
        $reversed = $this->declared->linkedBy($attribute);
        $patterns = $reversed === null
            ? LinkDescription::optionPatterns($attribute)
            : [];

        foreach (array_chunk($normalized, self::ENTRIES_PER_FETCH) as $chunk) {
            $params = [
                $owner->normalizedString(),
                $reversed ?? Attribute::normalizeName($attribute),
                ...$patterns,
                ...$chunk,
            ];

            yield from $this->rowsOf($this->connection->execute(
                $reversed === null
                    ? $this->dialect->queryHeldLinkValues(
                        count($chunk),
                        count($patterns),
                    )
                    : $this->dialect->queryHeldBacklinkValues(count($chunk)),
                $params,
            ));
        }
    }

    /**
     * The values of one attribute, read from the entry holding them or, for a back-link, from the entries naming it.
     *
     * @param list<string> $patterns
     */
    private function valueRows(
        Dn $owner,
        string $attribute,
        array $patterns,
        string $forward,
        string $backward,
    ): PooledStatement {
        $reversed = $this->declared->linkedBy($attribute);

        if ($reversed !== null) {
            return $this->connection->execute(
                $backward,
                [
                    $owner->normalizedString(),
                    $reversed,
                ],
            );
        }

        return $this->connection->execute(
            $forward,
            [
                $owner->normalizedString(),
                Attribute::normalizeName($attribute),
                ...$patterns,
            ],
        );
    }

    /**
     * The statement's rows, since a pooled statement hands them over one at a time.
     *
     * @return Generator<int, array<array-key, mixed>>
     */
    private function rowsOf(PooledStatement $statement): Generator
    {
        while (($row = $statement->fetch()) !== false) {
            if (is_array($row)) {
                yield $row;
            }
        }
    }

    /**
     * The value a row gives back: the DN it names, then any uid a forward link was written with.
     *
     * @param array<array-key, mixed> $row
     */
    private function valueOf(array $row): string
    {
        return LinkTarget::valueOf(
            $this->stringColumn($row['dn'] ?? null),
            $this->stringColumn($row['target_uid'] ?? null),
        );
    }

    private function entryIdOf(mixed $row): int
    {
        if (!is_array($row)) {
            return 0;
        }

        return $this->intColumn($row['entry_id'] ?? null);
    }
}
