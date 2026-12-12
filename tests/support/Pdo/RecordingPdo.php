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
 * A real PDO connection that records the statements it prepares and executes.
 */
final class RecordingPdo extends PDO
{
    /**
     * @var list<string>
     */
    public array $prepared = [];

    /**
     * @var list<string>
     */
    public array $executed = [];

    /**
     * @var ArrayObject<int, string>
     */
    private readonly ArrayObject $runs;

    /**
     * @var ArrayObject<int, array{string, array<int|string, array{mixed, int}>}>
     */
    private readonly ArrayObject $bindings;

    /**
     * @param array<int|string, mixed>|null $options
     */
    public function __construct(
        string $dsn,
        ?string $username = null,
        ?string $password = null,
        ?array $options = null,
    ) {
        parent::__construct(
            $dsn,
            $username,
            $password,
            $options,
        );
        $this->runs = new ArrayObject();
        $this->bindings = new ArrayObject();
        $this->setAttribute(
            PDO::ATTR_STATEMENT_CLASS,
            [RecordingPdoStatement::class],
        );
    }

    /**
     * The prepared statements run whose query holds the needle, once for each time it ran.
     *
     * @return list<string>
     */
    public function runsMatching(string $needle): array
    {
        return array_values(array_filter(
            $this->runs->getArrayCopy(),
            static fn(string $query): bool => str_contains(
                $query,
                $needle,
            ),
        ));
    }

    /**
     * Drops everything recorded so far, letting a test seeding many entries keep only what it asserts on.
     */
    public function forget(): void
    {
        $this->prepared = [];
        $this->executed = [];
        $this->runs->exchangeArray([]);
        $this->bindings->exchangeArray([]);
    }

    /**
     * Bound parameter tuples [value, pdoType] for each executed statement whose query holds the needle.
     *
     * @return list<array<int|string, array{mixed, int}>>
     */
    public function bindingsMatching(string $needle): array
    {
        $matched = [];

        foreach ($this->bindings->getArrayCopy() as [$query, $bindings]) {
            if (str_contains($query, $needle)) {
                $matched[] = $bindings;
            }
        }

        return $matched;
    }

    /**
     * @param array<int|string, mixed> $options
     */
    public function prepare(
        string $query,
        array $options = [],
    ): PDOStatement|false {
        $this->prepared[] = $query;
        $statement = parent::prepare(
            $query,
            $options,
        );
        if ($statement instanceof RecordingPdoStatement) {
            $statement->recordInto(
                $this->runs,
                $this->bindings,
            );
        }

        return $statement;
    }

    public function exec(string $statement): int|false
    {
        $this->executed[] = $statement;

        return parent::exec($statement);
    }

    /**
     * @return list<string>
     */
    public function preparedMatching(string $needle): array
    {
        return array_values(array_filter(
            $this->prepared,
            static fn(string $query): bool => str_contains($query, $needle),
        ));
    }

    /**
     * @return list<string>
     */
    public function executedMatching(string $needle): array
    {
        return array_values(array_filter(
            $this->executed,
            static fn(string $statement): bool => str_contains($statement, $needle),
        ));
    }
}
