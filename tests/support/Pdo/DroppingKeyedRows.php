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

namespace Tests\Support\FreeDSx\Ldap\Pdo;

use ArrayObject;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\KeyedRows;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ListQuerySpec;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\PdoListQueryBuilder;
use Generator;
use LogicException;

use function in_array;
use function sprintf;

/**
 * Reads rows by key but loses the named entries, as if they left the list once their keys were read.
 */
final readonly class DroppingKeyedRows extends KeyedRows
{
    /**
     * @var ArrayObject<int, bool>
     */
    private ArrayObject $requested;

    /**
     * @param list<string> $droppedDns
     */
    public function __construct(
        PdoConnection $connection,
        PdoListQueryBuilder $queryBuilder,
        private array $droppedDns,
    ) {
        parent::__construct(
            $connection,
            $queryBuilder,
        );
        $this->requested = new ArrayObject(self::noKeys());
    }

    /**
     * @param list<int> $keys
     * @return Generator<int, array<array-key, mixed>>
     * @throws LogicException when a key is asked for again, as a read that stalls would otherwise never end.
     */
    public function rowsOf(
        ListQuerySpec $spec,
        array $keys,
    ): Generator {
        foreach ($keys as $key) {
            if (isset($this->requested[$key])) {
                throw new LogicException(sprintf(
                    'The rows of key %d were asked for twice.',
                    $key,
                ));
            }
            $this->requested[$key] = true;
        }
        $rows = parent::rowsOf(
            $spec,
            $keys,
        );

        foreach ($rows as $row) {
            $isDropped = in_array(
                $row['lc_dn'] ?? null,
                $this->droppedDns,
                true,
            );

            if (!$isDropped) {
                yield $row;
            }
        }
    }

    /**
     * @return array<int, bool>
     */
    private static function noKeys(): array
    {
        return [];
    }
}
