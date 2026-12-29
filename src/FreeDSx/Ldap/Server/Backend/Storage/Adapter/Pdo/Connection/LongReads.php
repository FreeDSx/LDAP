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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Statement\PdoStatementPool;

/**
 * Keeps reads that go over a large part of a SQLite directory apart from the others, once it is large.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class LongReads
{
    /**
     * Sorting 5,000 entries or reading 100,000 values takes about 10 ms, and no table has more rows than its last key.
     */
    private const IS_LARGE = <<<SQL
        SELECT EXISTS (SELECT 1 FROM entries WHERE entry_id >= 5000)
            OR EXISTS (SELECT 1 FROM entry_attribute_values WHERE value_id >= 100000)
            OR EXISTS (SELECT 1 FROM entry_attribute_links WHERE rowid >= 100000)
        SQL;

    public function __construct(
        private PdoStatementPool $apart,
        private PdoStatementPool $others,
    ) {}

    /**
     * The statements to use, or null while the directory is small.
     */
    public function statements(): ?PdoStatementPool
    {
        $isLarge = $this->others
            ->execute(self::IS_LARGE)
            ->fetchIntColumn();

        return $isLarge === 1
            ? $this->apart
            : null;
    }

    public function reset(): void
    {
        $this->apart->reset();
    }
}
