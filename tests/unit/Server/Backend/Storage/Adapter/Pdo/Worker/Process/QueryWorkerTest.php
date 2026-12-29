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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Process;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\ConnectionSettings;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Message;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\MessageBuffer;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Operation;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Reply;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Process\QueryWorker;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Process\ServerConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Process\ServerGoneException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Process\WorkerDatabase;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use PDO;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

use function array_column;
use function array_filter;
use function array_map;
use function array_shift;
use function count;
use function sprintf;

final class QueryWorkerTest extends TestCase
{
    private const COUNT_TO = 'WITH RECURSIVE counted(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM counted WHERE n < %d)'
        . ' SELECT n FROM counted';

    /**
     * @var list<string>
     */
    private array $sent = [];

    public function test_a_small_result_is_sent_along_with_what_ends_it(): void
    {
        $replies = $this->replies(Message::of(
            Operation::Query,
            [
                'SELECT typeof(?) AS first, typeof(?) AS second',
                [
                    1 => [5, PDO::PARAM_INT],
                    2 => ['5', PDO::PARAM_STR],
                ],
            ],
        ));

        self::assertSame(
            [
                [Reply::Rows, [['first' => 'integer', 'second' => 'text']]],
                [Reply::Done, [false, 0]],
            ],
            $replies,
        );
        self::assertCount(
            1,
            $this->sent,
        );
    }

    public function test_a_result_of_many_rows_is_split(): void
    {
        $replies = $this->replies(self::query(sprintf(
            self::COUNT_TO,
            450,
        )));

        self::assertSame(
            [200, 200, 50],
            array_map(
                static fn(array $reply): int => count($reply[1]),
                array_filter(
                    $replies,
                    static fn(array $reply): bool => $reply[0] === Reply::Rows,
                ),
            ),
        );
    }

    public function test_a_large_row_is_sent_without_waiting_for_the_next_one(): void
    {
        $replies = $this->replies(self::query('SELECT zeroblob(262144) UNION ALL SELECT zeroblob(262144)'));

        self::assertSame(
            [Reply::Rows, Reply::Rows, Reply::Done],
            array_column(
                $replies,
                0,
            ),
        );
        self::assertCount(
            3,
            $this->sent,
        );
    }

    public function test_a_statement_that_fails_is_answered_and_the_next_one_runs(): void
    {
        $replies = $this->replies(
            self::query('SELECT * FROM missing'),
            self::query('SELECT 1 AS one'),
        );

        self::assertSame(
            [
                [
                    Reply::Failed,
                    [
                        false,
                        'SQLSTATE[HY000]: General error: 1 no such table: missing',
                        ['HY000', 1, 'no such table: missing'],
                    ],
                ],
                [Reply::Rows, [['one' => 1]]],
                [Reply::Done, [false, 0]],
            ],
            $replies,
        );
    }

    public function test_every_answer_tells_whether_a_transaction_is_open(): void
    {
        $replies = $this->replies(
            Message::of(Operation::Begin),
            self::command('CREATE TABLE things (id INTEGER)'),
            self::command('INSERT INTO things VALUES (1), (2)'),
            self::query('SELECT * FROM missing'),
            Message::of(Operation::Commit),
            Message::of(Operation::Begin),
            Message::of(Operation::RollBack),
            Message::of(Operation::RollBack),
        );

        self::assertSame(
            [true, true, true, true, false, true, false, false],
            array_map(
                static fn(array $reply): mixed => $reply[1][0],
                $replies,
            ),
        );
        self::assertSame(
            2,
            $replies[2][1][1],
        );
        self::assertSame(
            Reply::Failed,
            $replies[7][0],
        );
    }

    public function test_a_statement_after_a_disconnect_runs_on_a_new_connection(): void
    {
        $replies = $this->replies(
            self::command('CREATE TABLE things (id INTEGER)'),
            self::query('SELECT * FROM things'),
            Message::of(Operation::Disconnect),
            self::query('SELECT * FROM things'),
        );

        self::assertSame(
            [Reply::Done, Reply::Done, Reply::Failed],
            array_column(
                $replies,
                0,
            ),
        );
    }

    public function test_a_database_that_cannot_be_opened_is_reported_as_not_connected(): void
    {
        $replies = $this->repliesFrom(
            PdoConfig::forSqlite(__DIR__ . '/missing/ldap.sqlite'),
            self::query('SELECT 1'),
        );

        self::assertCount(
            1,
            $replies,
        );
        self::assertSame(
            Reply::Failed,
            $replies[0][0],
        );
        self::assertSame(
            ['08001', 14, 'unable to open database file'],
            $replies[0][1][2],
        );
    }

    public function test_a_statement_is_kept_with_the_size_of_its_values(): void
    {
        $statement = (new PDO('sqlite::memory:'))->prepare('SELECT ?, ?, ?');
        $database = $this->createMock(WorkerDatabase::class);
        $database
            ->method('prepare')
            ->willReturn($statement);
        $database
            ->expects(self::once())
            ->method('keep')
            ->with(
                'SELECT ?, ?, ?',
                $statement,
                8,
            );
        $server = $this->serverSending(Message::of(
            Operation::Query,
            [
                'SELECT ?, ?, ?',
                [
                    1 => ['three', PDO::PARAM_STR],
                    2 => [12, PDO::PARAM_INT],
                    3 => ['two', PDO::PARAM_STR],
                ],
            ],
        ));

        (new QueryWorker(
            $server,
            $database,
        ))->run();
    }

    /**
     * @return list<array{Reply, array<array-key, mixed>}>
     */
    private function replies(Message ...$messages): array
    {
        return $this->repliesFrom(
            PdoConfig::forSqlite(':memory:'),
            ...$messages,
        );
    }

    /**
     * @return list<array{Reply, array<array-key, mixed>}>
     */
    private function repliesFrom(
        PdoConfig $config,
        Message ...$messages,
    ): array {
        $server = $this->serverSending(
            Message::of(
                Operation::Configure,
                ConnectionSettings::of($config)->toArray(),
            ),
            ...$messages,
        );
        (new QueryWorker($server))->run();

        $received = new MessageBuffer();
        foreach ($this->sent as $bytes) {
            $received->add($bytes);
        }
        $replies = [];
        while (($reply = $received->take()) !== null) {
            $replies[] = [
                Reply::from($reply->type),
                $reply->content(),
            ];
        }

        return $replies;
    }

    private function serverSending(Message ...$messages): ServerConnection&MockObject
    {
        $server = $this->createMock(ServerConnection::class);
        $server
            ->method('receive')
            ->willReturnCallback(static function () use (&$messages): Message {
                return array_shift($messages) ?? throw new ServerGoneException('Nothing is left to send.');
            });
        $server
            ->method('send')
            ->willReturnCallback(function (string $bytes): void {
                $this->sent[] = $bytes;
            });

        return $server;
    }

    private static function query(string $query): Message
    {
        return Message::of(
            Operation::Query,
            [$query, []],
        );
    }

    private static function command(string $statement): Message
    {
        return Message::of(
            Operation::Command,
            [$statement],
        );
    }
}
