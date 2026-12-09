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

namespace FreeDSx\Ldap\Server\Initialization\Advisory;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SqliteHeapReading;
use FreeDSx\Ldap\Server\Initialization\AdvisoryInterface;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConcurrencyLimitReason;

/**
 * A SQLite heap limit below what one connection needs leaves queries too little memory to work in.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SqliteHeapLimitAdvisory implements AdvisoryInterface
{
    public function __construct(private SqliteHeapReading $reading) {}

    public function warnings(): array
    {
        $heap = $this->reading->heap();
        if (!$heap->isBelowConnectionMinimum()) {
            return [];
        }

        return [
            InitializationWarning::concurrencyLimited(
                ConcurrencyLimitReason::SqliteHeapLimit,
                [
                    'sqlite_heap_limit' => $heap->limit,
                    'connection_minimum' => $heap->connectionMinimum(),
                ],
            ),
        ];
    }
}
