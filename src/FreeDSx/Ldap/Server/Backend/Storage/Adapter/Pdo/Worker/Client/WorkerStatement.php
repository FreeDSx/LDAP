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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Client;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Operation;
use PDO;
use PDOException;
use PDOStatement;

use function array_values;

/**
 * A statement run by a query worker, with its whole result handed over at once.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class WorkerStatement extends PDOStatement
{
    /**
     * @var array<array-key, array{mixed, int}> Each value with its PDO type, by position.
     */
    private array $parameters = [];

    private WorkerAnswer $answer;

    public function __construct(
        private readonly WorkerPdo $pdo,
        private readonly string $query,
    ) {
        $this->answer = new WorkerAnswer();
    }

    public function bindValue(
        string|int $param,
        mixed $value,
        int $type = PDO::PARAM_STR,
    ): bool {
        $this->parameters[$param] = [
            $value,
            $type,
        ];

        return true;
    }

    /**
     * @param ?array<array-key, mixed> $params Replaces the bound values, by position.
     * @throws PDOException
     */
    public function execute(?array $params = null): bool
    {
        if ($params !== null) {
            $this->parameters = [];
            foreach (array_values($params) as $index => $value) {
                $this->bindValue(
                    $index + 1,
                    $value,
                );
            }
        }
        $this->closeCursor();
        $parameters = $this->parameters;

        // They can be large, and every run binds them anew.
        $this->parameters = [];
        $this->answer = $this->pdo->run(
            Operation::Query,
            [
                $this->query,
                $parameters,
            ],
        );

        return true;
    }

    /**
     * Rows are always keyed by column name, whatever mode is given.
     */
    public function fetch(
        int $mode = PDO::FETCH_DEFAULT,
        int $cursorOrientation = PDO::FETCH_ORI_NEXT,
        int $cursorOffset = 0,
    ): mixed {
        return $this->answer->nextRow();
    }

    public function fetchColumn(int $column = 0): mixed
    {
        $row = $this->answer->nextRow();

        return $row === false
            ? false
            : array_values($row)[$column];
    }

    /**
     * @return list<mixed>
     */
    public function fetchAll(
        int $mode = PDO::FETCH_DEFAULT,
        mixed ...$args,
    ): array {
        $rows = [];
        while (($row = $this->answer->nextRow()) !== false) {
            $rows[] = $mode === PDO::FETCH_COLUMN
                ? array_values($row)[0]
                : $row;
        }

        return $rows;
    }

    public function rowCount(): int
    {
        return $this->answer->affected;
    }

    public function closeCursor(): bool
    {
        $this->answer = new WorkerAnswer();

        return true;
    }
}
