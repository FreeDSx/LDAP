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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;

/**
 * Immutable SQL + bound parameters pair.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class SqlQuery
{
    /**
     * @param list<string|int> $params
     * @param bool $isLong Whether it can go over a large part of the directory, however few rows it returns.
     */
    public function __construct(
        public string $sql,
        public array $params = [],
        public bool $isLong = false,
    ) {}

    /**
     * The condition that an entry is in the set of the filter's matches.
     */
    public static function matching(SqlFilterResult $filter): self
    {
        return new self(
            $filter->sql,
            $filter->params,
            $filter->shape->readsWholeSets(),
        );
    }

    /**
     * The condition checked on each entry, or on the set of matches where the filter has no other form.
     */
    public static function matchingEach(SqlFilterResult $filter): self
    {
        return $filter->correlatedSql === null
            ? self::matching($filter)
            : new self(
                $filter->correlatedSql,
                $filter->params,
            );
    }

    /**
     * Returns a new instance with the given SQL appended and params merged.
     *
     * @param list<string|int> $additionalParams
     */
    public function appending(
        string $sql,
        array $additionalParams = [],
    ): self {
        return new self(
            $this->sql . $sql,
            array_merge(
                $this->params,
                $additionalParams,
            ),
            $this->isLong,
        );
    }
}
