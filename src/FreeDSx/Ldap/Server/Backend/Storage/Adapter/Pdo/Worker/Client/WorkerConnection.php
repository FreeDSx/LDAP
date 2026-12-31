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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Message;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\MessageBuffer;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Operation;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\QueryException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Reply;
use FreeDSx\Ldap\Server\System\Process\Script\BlockingWait;
use FreeDSx\Socket\Exception\ConnectionException;
use FreeDSx\Socket\SocketInterface;
use SensitiveParameter;
use Throwable;

use function implode;
use function strlen;
use function substr;

/**
 * The server's connection to a query worker, on which only the task that asks waits for the answer.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class WorkerConnection
{
    /**
     * The socket copies what is left of a write each time that the worker takes some of it.
     */
    private const MAX_WRITE_SIZE = 262_144;

    private readonly MessageBuffer $received;

    /**
     * @var array<int, string> The packed operations to send ahead of the next one, by the kind of operation.
     */
    private array $unsent = [];

    private bool $isAnswerDue = false;

    private bool $isInTransaction = false;

    public function __construct(
        private readonly SocketInterface $socket,
        private readonly BlockingWait $blockingWait,
    ) {
        $this->received = new MessageBuffer();
    }

    /**
     * Has an operation that is not answered sent along with the next one that is, without waiting for anything.
     *
     * @param array<array-key, mixed> $arguments
     */
    public function tell(
        Operation $operation,
        #[SensitiveParameter]
        array $arguments = [],
    ): void {
        $this->unsent[$operation->value] = Message::of(
            $operation,
            $arguments,
        )->toBytes();
    }

    /**
     * @param array<array-key, mixed> $arguments
     * @throws QueryException when the operation failed or the worker is gone.
     */
    public function ask(
        Operation $operation,
        array $arguments,
    ): WorkerAnswer {
        $batches = [];
        $this->isAnswerDue = true;
        // A commit can wait for the disk, and gives up its lock by itself.
        $mayBlock = $arguments !== [SqliteDialect::COMMIT];

        try {
            $this->send(Message::of(
                $operation,
                $arguments,
            ));
            while (($reply = $this->receive($mayBlock))->type === Reply::Rows->value) {
                $batches[] = $reply;
            }
        } catch (Throwable $e) {
            // Whatever is still to come would be taken for the answer to the next operation.
            $this->lose($e);
        }
        $this->isAnswerDue = false;

        return $reply->type === Reply::Failed->value
            ? $this->fail($reply)
            : $this->finish(
                $reply,
                $batches,
            );
    }

    /**
     * Whether the last operation left the worker inside of a transaction.
     */
    public function isInTransaction(): bool
    {
        return $this->isInTransaction;
    }

    /**
     * Whether it is open and not still due an answer, such as one whose task was dropped.
     */
    public function isReady(): bool
    {
        return !$this->isAnswerDue && $this->socket->isConnected();
    }

    public function close(): void
    {
        $this->isInTransaction = false;
        // PHP keeps the socket of a process open until that process is gone unless it is closed like this.
        $this->socket->close(shutdown: false);
    }

    /**
     * @param list<Message> $batches
     */
    private function finish(
        Message $done,
        array $batches,
    ): WorkerAnswer {
        /** @var array{bool, int} $content */
        $content = $done->content();
        [$this->isInTransaction, $affected] = $content;

        return new WorkerAnswer(
            $batches,
            $affected,
        );
    }

    /**
     * @throws QueryException
     */
    private function fail(Message $failure): never
    {
        /** @var array{bool, string, ?array<array-key, mixed>} $content */
        $content = $failure->content();
        [$this->isInTransaction, $message, $errorInfo] = $content;

        throw new QueryException(
            $message,
            $errorInfo,
        );
    }

    /**
     * @throws ConnectionException
     * @throws QueryException
     */
    private function receive(bool $mayBlock): Message
    {
        while (($message = $this->received->take()) === null) {
            if ($mayBlock) {
                $this->blockingWait->forOutput();
            }
            $bytes = $this->socket->read();
            if ($bytes === false) {
                throw new QueryException(
                    'The process that runs the database queries has ended.',
                    [QueryException::CONNECTION_FAILED],
                );
            }
            $this->received->add($bytes);
        }

        return $message;
    }

    /**
     * @throws ConnectionException
     */
    private function send(Message $message): void
    {
        $bytes = implode($this->unsent) . $message->toBytes();
        $this->unsent = [];
        $length = strlen($bytes);

        for ($sent = 0; $sent < $length; $sent += self::MAX_WRITE_SIZE) {
            $this->socket->write(substr(
                $bytes,
                $sent,
                self::MAX_WRITE_SIZE,
            ));
        }
    }

    /**
     * @throws QueryException
     */
    private function lose(Throwable $cause): never
    {
        $this->close();

        throw $cause instanceof QueryException
            ? $cause
            : new QueryException(
                'The process that runs the database queries could not be reached.',
                [QueryException::CONNECTION_FAILED],
                $cause,
            );
    }
}
