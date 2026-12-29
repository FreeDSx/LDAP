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

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoEntryListDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterUtility;

use function array_pad;
use function count;
use function sprintf;

/**
 * Fetches entries by key and rechecks their scope and filter in case they changed.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class KeyedQueries
{
    /**
     * Keys one read by key takes, well inside the placeholder limits of every supported driver.
     */
    public const KEYS_PER_READ = 512;

    /**
     * Key counts a read by key is padded to, keeping every read to a few prepared statements.
     */
    private const KEY_READ_SIZES = [
        8,
        64,
        self::KEYS_PER_READ,
    ];

    public function __construct(
        private PdoEntryListDialectInterface $dialect,
        private ListScopeConditions $conditions,
    ) {}

    /**
     * Reads the entries that still belong to the list.
     *
     * @param non-empty-list<int> $keys
     * @throws RuntimeException when given more keys than one read takes.
     */
    public function entries(
        ListQuerySpec $spec,
        array $keys,
    ): SqlQuery {
        $padded = self::padded($keys);
        $query = new SqlQuery(
            $this->dialect->queryFetchAll($spec->entryColumns())
                . ' WHERE entry_id IN (' . SqlFilterUtility::markers(count($padded)) . ')',
            $padded,
        );
        $scope = $this->conditions->forEntry($spec);

        if ($scope->sql !== '') {
            $query = $query->appending(
                ' AND ' . $scope->sql,
                $scope->params,
            );
        }

        return $this->recheck(
            $query,
            $spec,
        );
    }

    private function recheck(
        SqlQuery $query,
        ListQuerySpec $spec,
    ): SqlQuery {
        // Inexact filters are checked when the entry is read.
        if ($spec->filter?->isExact === true) {
            $check = SqlQuery::matchingEach($spec->filter);
            $query = new SqlQuery(
                "$query->sql AND ($check->sql)",
                [...$query->params, ...$check->params],
                $check->isLong,
            );
        }
        $subentryCondition = $this->conditions->subentries($spec);

        return $subentryCondition === null
            ? $query
            : $query->appending(' AND ' . $subentryCondition);
    }

    /**
     * The keys repeated up to the next read size, since a repeated key reads nothing more.
     *
     * @param non-empty-list<int> $keys
     * @return non-empty-list<int>
     * @throws RuntimeException when given more keys than one read takes.
     */
    private static function padded(array $keys): array
    {
        foreach (self::KEY_READ_SIZES as $size) {
            if (count($keys) <= $size) {
                return array_pad(
                    $keys,
                    $size,
                    $keys[0],
                );
            }
        }

        throw new RuntimeException(sprintf(
            'One read by key takes at most %d keys.',
            self::KEYS_PER_READ,
        ));
    }
}
