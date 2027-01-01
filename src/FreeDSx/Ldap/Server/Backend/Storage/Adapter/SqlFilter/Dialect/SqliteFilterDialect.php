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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Dialect;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql\PdoDnKeyDialectTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterUtility;

/**
 * SQLite dialect primitives for SQL filter translation.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class SqliteFilterDialect implements SqlFilterDialectInterface
{
    use PdoDnKeyDialectTrait;

    public function castToNumeric(string $expression): string
    {
        return "CAST($expression AS INTEGER)";
    }

    /**
     * SQLite saturates an integer cast at the signed 64-bit limits.
     */
    public function numericCastBound(): string
    {
        return '9223372036854775807';
    }

    /**
     * A byte range seeks the BINARY index on the already folded value where SQLite LIKE cannot.
     */
    public function prefixCondition(string $alias): string
    {
        return "$alias >= ? AND $alias < ?";
    }

    /**
     * @return list<string>
     */
    public function prefixParams(string $prefix): array
    {
        return [
            $prefix,
            SqlFilterUtility::prefixUpperBound($prefix),
        ];
    }
}
