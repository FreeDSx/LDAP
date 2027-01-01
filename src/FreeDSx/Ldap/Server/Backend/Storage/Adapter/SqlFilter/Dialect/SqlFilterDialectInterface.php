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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoDnKeyDialectInterface;

/**
 * Dialect-specific SQL primitives needed when translating LDAP filters.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface SqlFilterDialectInterface extends PdoDnKeyDialectInterface
{
    /**
     * Wraps an expression in a dialect-specific integer cast for numeric ordering comparisons.
     */
    public function castToNumeric(string $expression): string;

    /**
     * The maximum integer allowed for a numeric cast in this dialect.
     */
    public function numericCastBound(): string;

    /**
     * A condition on the value alias matching every value starting with the prefix bound by prefixParams().
     */
    public function prefixCondition(string $alias): string;

    /**
     * The parameters bound by prefixCondition() for a non-empty prepared prefix.
     *
     * @return list<string>
     */
    public function prefixParams(string $prefix): array;
}
