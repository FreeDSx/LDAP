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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Client;

use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Client\WorkerConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Message;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\MessageBuffer;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Operation;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\QueryException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Reply;
use FreeDSx\Ldap\Server\System\Process\Script\BlockingWait;
use FreeDSx\Socket\Io\Waiter\EventLoopWaiter;
use FreeDSx\Socket\Socket;
use FreeDSx\Socket\SocketOptions;
use PHPUnit\Framework\TestCase;

use function fclose;
use function fread;
use function fwrite;
use function str_split;
use function stream_get_contents;
use function stream_set_timeout;
use function stream_socket_pair;

use const PHP_OS_FAMILY;
use const STREAM_IPPROTO_IP;
use const STREAM_PF_INET;
use const STREAM_PF_UNIX;
use const STREAM_SOCK_STREAM;

final class WorkerConnectionTest extends TestCase
{
    private EventLoop $loop;

    /**
     * @var resource
     */
    private $worker;

    private Socket $socket;

    private WorkerConnection $subject;

    protected function setUp(): void
    {
        $pair = stream_socket_pair(
            PHP_OS_FAMILY === 'Windows' ? STREAM_PF_INET : STREAM_PF_UNIX,
            STREAM_SOCK_STREAM,
            STREAM_IPPROTO_IP,
        );
        self::assertIsArray($pair);
        $this->worker = $pair[1];
        stream_set_timeout(
            $this->worker,
            5,
        );
        $this->loop = EventLoop::create();
        $this->socket = new Socket(
            $pair[0],
            (new SocketOptions())->setStreamWaiter(new EventLoopWaiter($this->loop)),
        );
        $this->subject = new WorkerConnection(
            $this->socket,
            new BlockingWait(
                $pair[0],
                0,
            ),
        );
    }

    public function test_an_operation_without_an_answer_is_sent_ahead_of_the_next_one(): void
    {
        $this->subject->tell(
            Operation::Configure,
            ['first'],
        );
        $this->subject->tell(Operation::Disconnect);
        $this->replyWith(
            Reply::Done,
            [false, 0],
        );
        $this->loop->run(function (): void {
            $this->subject->ask(
                Operation::Begin,
                [],
            );
        });

        self::assertSame(
            [Operation::Configure->value, Operation::Disconnect->value, Operation::Begin->value],
            $this->sentOperations(),
        );
    }

    public function test_an_operation_without_an_answer_told_twice_is_sent_once(): void
    {
        $this->subject->tell(Operation::Disconnect);
        $this->subject->tell(Operation::Disconnect);
        $this->replyWith(
            Reply::Done,
            [true, 0],
        );
        $this->replyWith(
            Reply::Done,
            [false, 0],
        );
        $this->loop->run(function (): void {
            $this->subject->ask(
                Operation::Begin,
                [],
            );
            $this->subject->ask(
                Operation::Commit,
                [],
            );
        });

        self::assertSame(
            [Operation::Disconnect->value, Operation::Begin->value, Operation::Commit->value],
            $this->sentOperations(),
        );
    }

    public function test_it_waits_for_the_rest_of_a_reply_that_arrives_in_pieces(): void
    {
        $rows = [];

        $this->loop->run(function () use (&$rows): void {
            $this->loop->spawn(function (): void {
                $reply = $this->reply(
                    Reply::Rows,
                    [['id' => 1], ['id' => 2]],
                ) . $this->reply(
                    Reply::Done,
                    [false, 2],
                );
                $pieces = str_split(
                    $reply,
                    7,
                );
                foreach ($pieces as $piece) {
                    fwrite(
                        $this->worker,
                        $piece,
                    );
                    $this->loop->sleep(0.0);
                }
            });
            $answer = $this->subject->ask(
                Operation::Query,
                ['SELECT 1', []],
            );
            while (($row = $answer->nextRow()) !== false) {
                $rows[] = $row;
            }
        });

        self::assertSame(
            [['id' => 1], ['id' => 2]],
            $rows,
        );
    }

    public function test_a_commit_does_not_hold_up_the_other_tasks(): void
    {
        $blockingWait = $this->createMock(BlockingWait::class);
        $blockingWait
            ->expects(self::once())
            ->method('forOutput');
        $subject = new WorkerConnection(
            $this->socket,
            $blockingWait,
        );

        $this->loop->run(function () use ($subject): void {
            foreach (['BEGIN IMMEDIATE', 'COMMIT'] as $command) {
                $this->replyWith(
                    Reply::Done,
                    [true, 0],
                );
                $subject->ask(
                    Operation::Command,
                    [$command],
                );
            }
        });
    }

    public function test_it_stays_open_after_a_failed_statement(): void
    {
        $this->replyWith(
            Reply::Failed,
            [true, 'Duplicate entry', ['23000', 1062, 'Duplicate entry']],
        );
        $error = $this->askAndFail();

        self::assertSame(
            'Duplicate entry',
            $error->getMessage(),
        );
        self::assertSame(
            ['23000', 1062, 'Duplicate entry'],
            $error->errorInfo,
        );
        self::assertTrue($this->subject->isReady());
        self::assertTrue($this->subject->isInTransaction());
    }

    public function test_it_closes_when_the_worker_ends_before_the_whole_reply_arrived(): void
    {
        $this->replyWith(
            Reply::Rows,
            [['id' => 1]],
        );
        fclose($this->worker);
        $error = $this->askAndFail();

        self::assertSame(
            [QueryException::CONNECTION_FAILED],
            $error->errorInfo,
        );
        self::assertFalse($this->subject->isReady());
    }

    public function test_it_is_not_ready_until_the_answer_arrived(): void
    {
        $isReady = [$this->subject->isReady()];

        $this->loop->run(function () use (&$isReady): void {
            $this->loop->spawn(fn() => $this->subject->ask(
                Operation::Begin,
                [],
            ));
            $this->loop->sleep(0.0);
            $isReady[] = $this->subject->isReady();
            $this->replyWith(
                Reply::Done,
                [true, 0],
            );
        });
        $isReady[] = $this->subject->isReady();

        self::assertSame(
            [true, false, true],
            $isReady,
        );
    }

    public function test_it_is_not_ready_once_the_worker_is_gone(): void
    {
        $wasReady = $this->subject->isReady();
        fclose($this->worker);

        self::assertTrue($wasReady);
        self::assertFalse($this->subject->isReady());
    }

    public function test_it_forgets_the_transaction_of_a_worker_that_ended(): void
    {
        $this->replyWith(
            Reply::Done,
            [true, 0],
        );
        $this->loop->run(function (): void {
            $this->subject->ask(
                Operation::Begin,
                [],
            );
        });
        $wasInTransaction = $this->subject->isInTransaction();
        fclose($this->worker);
        $this->askAndFail();

        self::assertTrue($wasInTransaction);
        self::assertFalse($this->subject->isInTransaction());
    }

    public function test_an_operation_on_a_closed_connection_fails(): void
    {
        $this->subject->close();

        self::assertSame(
            [QueryException::CONNECTION_FAILED],
            $this->askAndFail()->errorInfo,
        );
    }

    public function test_the_worker_sees_the_connection_end_once_it_is_closed(): void
    {
        $this->subject->close();

        self::assertSame(
            '',
            fread(
                $this->worker,
                1,
            ),
        );
    }

    /**
     * @return list<int>
     */
    private function sentOperations(): array
    {
        $this->subject->close();
        $sent = new MessageBuffer();
        $sent->add((string) stream_get_contents($this->worker));
        $operations = [];

        while (($message = $sent->take()) !== null) {
            $operations[] = $message->type;
        }

        return $operations;
    }

    private function askAndFail(): QueryException
    {
        $error = null;

        $this->loop->run(function () use (&$error): void {
            try {
                $this->subject->ask(
                    Operation::Query,
                    ['SELECT 1', []],
                );
            } catch (QueryException $e) {
                $error = $e;
            }
        });
        self::assertInstanceOf(
            QueryException::class,
            $error,
        );

        return $error;
    }

    /**
     * @param array<array-key, mixed> $content
     */
    private function replyWith(
        Reply $type,
        array $content,
    ): void {
        fwrite(
            $this->worker,
            $this->reply(
                $type,
                $content,
            ),
        );
    }

    /**
     * @param array<array-key, mixed> $content
     */
    private function reply(
        Reply $type,
        array $content,
    ): string {
        return Message::of(
            $type,
            $content,
        )->toBytes();
    }
}
