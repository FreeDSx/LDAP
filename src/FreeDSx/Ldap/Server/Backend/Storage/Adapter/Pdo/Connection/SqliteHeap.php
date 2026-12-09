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

use FreeDSx\Ldap\Exception\RuntimeException;
use PDO;

use function in_array;
use function is_numeric;

/**
 * SQLite's native memory settings, as one connection reports them.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SqliteHeap
{
    /**
     * At the default cache size, sorted searches needed up to about 1.1 MiB beyond the page cache.
     */
    private const WORKING_MEMORY = 1_310_720;

    /**
     * @param int|null $limit the hard heap limit in bytes, 0 for none, or null for a build without one.
     * @param int $pageCacheSize the bytes one connection's page cache may hold.
     */
    public function __construct(
        public ?int $limit,
        public bool $countsMemory,
        public int $pageCacheSize,
    ) {}

    public static function of(PDO $pdo): self
    {
        $cacheSize = self::pragma(
            $pdo,
            'cache_size',
        ) ?? 0;

        // A negative cache size is in KiB, a positive one in pages.
        return new self(
            self::pragma(
                $pdo,
                'hard_heap_limit',
            ),
            !in_array(
                'DEFAULT_MEMSTATUS=0',
                self::compileOptions($pdo),
                true,
            ),
            $cacheSize < 0
                ? -$cacheSize * 1024
                : $cacheSize * (self::pragma(
                    $pdo,
                    'page_size',
                ) ?? 0),
        );
    }

    /**
     * @throws RuntimeException when this SQLite build cannot keep to a heap limit
     */
    public function assertEnforceable(): void
    {
        if ($this->limit === null) {
            throw new RuntimeException('A SQLite heap limit needs SQLite 3.31 or later.');
        }
        if (!$this->countsMemory) {
            throw new RuntimeException('This SQLite build does not count its memory, and cannot keep to a heap limit.');
        }
    }

    /**
     * The least memory one connection needs: its page cache plus what its queries work in.
     */
    public function connectionMinimum(): int
    {
        return $this->pageCacheSize + self::WORKING_MEMORY;
    }

    /**
     * Whether a heap limit leaves less memory than one connection needs.
     */
    public function isBelowConnectionMinimum(): bool
    {
        return $this->limit !== null
            && $this->limit > 0
            && $this->limit < $this->connectionMinimum();
    }

    private static function pragma(
        PDO $pdo,
        string $name,
    ): ?int {
        $statement = $pdo->query('PRAGMA ' . $name);
        $value = $statement === false
            ? false
            : $statement->fetchColumn();

        return is_numeric($value)
            ? (int) $value
            : null;
    }

    /**
     * @return array<mixed>
     */
    private static function compileOptions(PDO $pdo): array
    {
        $statement = $pdo->query('PRAGMA compile_options');

        return $statement === false
            ? []
            : $statement->fetchAll(PDO::FETCH_COLUMN);
    }
}
