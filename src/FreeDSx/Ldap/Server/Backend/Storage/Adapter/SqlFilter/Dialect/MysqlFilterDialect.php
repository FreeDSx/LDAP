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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql\PdoHashedDnKeyDialectTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterUtility;

use function str_repeat;

/**
 * MySQL/MariaDB dialect primitives for SQL filter translation.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class MysqlFilterDialect implements SqlFilterDialectInterface
{
    use PdoHashedDnKeyDialectTrait;

    public function castToNumeric(string $expression): string
    {
        return "CAST($expression AS DECIMAL(65,0))";
    }

    /**
     * MySQL saturates a cast to its widest decimal at 65 digits.
     */
    public function numericCastBound(): string
    {
        return str_repeat(
            '9',
            65,
        );
    }

    public function prefixCondition(string $alias): string
    {
        return "$alias LIKE ? ESCAPE '!'";
    }

    /**
     * @return list<string>
     */
    public function prefixParams(string $prefix): array
    {
        return [SqlFilterUtility::escape($prefix) . '%'];
    }
}
