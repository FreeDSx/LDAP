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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Process;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\ConnectionSettings;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Message;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Operation;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Reply;
use PDOException;
use PDOStatement;

use function array_column;
use function count;
use function is_array;
use function is_string;
use function strlen;

/**
 * Runs the statements a server sends to it, one after another, until that server is gone.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class QueryWorker
{
    private const MAX_BATCH_ROWS = 200;

    /**
     * The bytes of the values in a batch after which it is sent (256 KiB).
     */
    private const FULL_BATCH = 262_144;

    /**
     * Replies kept until the last one for the operation, for a small result to take a single write.
     */
    private string $unsent = '';

    public function __construct(
        private readonly ServerConnection $server,
        private readonly WorkerDatabase $database = new WorkerDatabase(),
    ) {}

    public function run(): void
    {
        while (true) {
            try {
                $this->handleNext();
            } catch (ServerGoneException) {
                return;
            }
        }
    }

    /**
     * @throws ServerGoneException
     */
    private function handleNext(): void
    {
        $message = $this->server->receive();
        $operation = Operation::from($message->type);
        $arguments = $message->content();

        // A large statement is not held twice while it runs.
        $message = null;
        $this->handle(
            $operation,
            $arguments,
        );
    }

    /**
     * @param array<array-key, mixed> $arguments
     */
    private function handle(
        Operation $operation,
        array $arguments,
    ): void {
        if ($operation === Operation::Configure) {
            /** @var array{string, ?string, ?string, array<array-key, mixed>, list<string>, ?int} $arguments */
            $this->database->configure(ConnectionSettings::fromArray($arguments));

            return;
        }
        if ($operation === Operation::Disconnect) {
            $this->database->disconnect();

            return;
        }

        try {
            $affected = $this->perform(
                $operation,
                $arguments,
            );
            $this->answer(
                Reply::Done,
                [
                    $this->database->isInTransaction(),
                    $affected,
                ],
            );
        } catch (PDOException $e) {
            $this->answer(
                Reply::Failed,
                [
                    $this->database->isInTransaction(),
                    $e->getMessage(),
                    $e->errorInfo,
                ],
            );
        }
    }

    /**
     * @param array<array-key, mixed> $arguments
     * @return int The number of rows affected.
     * @throws PDOException
     */
    private function perform(
        Operation $operation,
        array $arguments,
    ): int {
        if ($operation === Operation::Query) {
            /** @var array{string, array<int, array{scalar|null, int}>} $arguments */
            return $this->query(...$arguments);
        }
        $connection = $this->database->connection();
        if ($operation === Operation::Command) {
            /** @var array{string} $arguments */
            return (int) $connection->exec(...$arguments);
        }

        return (int) match ($operation) {
            Operation::Begin => $connection->beginTransaction(),
            Operation::Commit => $connection->commit(),
            default => $connection->rollBack(),
        };
    }

    /**
     * @param array<int, array{scalar|null, int}> $parameters Each value with its PDO type, by position.
     * @throws PDOException
     */
    private function query(
        string $query,
        array $parameters,
    ): int {
        $statement = $this->database->prepare($query);
        foreach ($parameters as $position => [$value, $type]) {
            $statement->bindValue(
                $position,
                $value,
                $type,
            );
        }
        $statement->execute();
        $affected = $statement->rowCount();
        if ($statement->columnCount() > 0) {
            $this->sendRows($statement);
        }
        $values = array_column(
            $parameters,
            0,
        );
        $this->database->keep(
            $query,
            $statement,
            self::sizeOf($values),
        );

        return $affected;
    }

    /**
     * @throws PDOException
     */
    private function sendRows(PDOStatement $statement): void
    {
        $rows = [];
        $size = 0;

        while (is_array($row = $statement->fetch())) {
            $rows[] = $row;
            $size += self::sizeOf($row);
            if ($size < self::FULL_BATCH && count($rows) < self::MAX_BATCH_ROWS) {
                continue;
            }
            $this->reply(
                Reply::Rows,
                $rows,
            );
            $rows = [];
            $size = 0;
        }
        $statement->closeCursor();

        if ($rows !== []) {
            $this->reply(
                Reply::Rows,
                $rows,
            );
        }
    }

    /**
     * @param array<array-key, mixed> $content
     */
    private function answer(
        Reply $type,
        array $content,
    ): void {
        $this->reply(
            $type,
            $content,
        );
        $this->flush();
    }

    /**
     * @param array<array-key, mixed> $content
     */
    private function reply(
        Reply $type,
        array $content,
    ): void {
        $this->unsent .= Message::of(
            $type,
            $content,
        )->toBytes();

        if (strlen($this->unsent) >= self::FULL_BATCH) {
            $this->flush();
        }
    }

    private function flush(): void
    {
        $this->server->send($this->unsent);
        $this->unsent = '';
    }

    /**
     * @param array<array-key, mixed> $values
     */
    private static function sizeOf(array $values): int
    {
        $size = 0;
        foreach ($values as $value) {
            $size += is_string($value)
                ? strlen($value)
                : 0;
        }

        return $size;
    }
}
