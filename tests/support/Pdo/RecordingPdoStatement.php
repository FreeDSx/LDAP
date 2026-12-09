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
use PDO;
use PDOStatement;

/**
 * A prepared statement that records its query and bound values each time it runs.
 */
final class RecordingPdoStatement extends PDOStatement
{
    /**
     * @var ?ArrayObject<int, string>
     */
    private ?ArrayObject $runs = null;

    /**
     * @var ?ArrayObject<int, array{string, array<int|string, array{mixed, int}>}>
     */
    private ?ArrayObject $bindings = null;

    /**
     * @var array<int|string, array{mixed, int}>
     */
    private array $currentBindings = [];

    /**
     * @param ArrayObject<int, string> $runs
     * @param ArrayObject<int, array{string, array<int|string, array{mixed, int}>}> $bindings
     */
    public function recordInto(
        ArrayObject $runs,
        ArrayObject $bindings,
    ): void {
        $this->runs = $runs;
        $this->bindings = $bindings;
    }

    public function bindValue(
        int|string $param,
        mixed $value,
        int $type = PDO::PARAM_STR,
    ): bool {
        $this->currentBindings[$param] = [$value, $type];

        return parent::bindValue(
            $param,
            $value,
            $type,
        );
    }

    /**
     * @param array<int|string, mixed>|null $params
     */
    public function execute(?array $params = null): bool
    {
        $this->runs?->append($this->queryString);
        $this->bindings?->append([
            $this->queryString,
            $this->currentBindings,
        ]);
        $this->currentBindings = [];

        return parent::execute($params);
    }
}
