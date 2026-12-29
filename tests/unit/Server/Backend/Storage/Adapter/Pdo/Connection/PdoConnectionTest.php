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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\ConnectionLoss;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\LongReads;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoTransactor;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SharedPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\SqlQuery;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Statement\PdoStatementPool;
use PDO;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\RecordingPdo;

use function array_map;
use function count;

final class PdoConnectionTest extends TestCase
{
    private RecordingPdo $first;

    private RecordingPdo $second;

    private PdoErrorFactory $errors;

    private PdoConnection $subject;

    protected function setUp(): void
    {
        $this->first = new RecordingPdo('sqlite::memory:');
        $this->second = new RecordingPdo('sqlite::memory:');
        $this->errors = new PdoErrorFactory(PdoDriver::Sqlite);
        $this->subject = $this->connectionWith();
    }

    public function test_reset_moves_the_next_query_onto_a_fresh_connection(): void
    {
        $this->subject->execute('SELECT 1');
        $this->subject->reset();
        $this->subject->execute('SELECT 1');

        self::assertCount(
            1,
            $this->first->preparedMatching('SELECT 1'),
        );
        self::assertCount(
            1,
            $this->second->preparedMatching('SELECT 1'),
        );
    }

    public function test_joining_an_open_transaction_opens_no_savepoint(): void
    {
        $this->subject->atomic(function (): void {
            $this->subject->joinAtomic(function (): void {
                $this->subject->execute('SELECT 1');
            });
        });

        self::assertSame(
            [],
            $this->first->executedMatching('SAVEPOINT'),
        );
    }

    public function test_a_committed_read_inside_a_transaction_leaves_its_connection(): void
    {
        $this->subject->atomic(function (): void {
            $this->subject->committed(fn() => $this->subject->execute('SELECT 1'));
            $this->subject->execute('SELECT 2');
        });

        self::assertSame(
            [
                [0, 1],
                [1, 0],
            ],
            [
                [
                    count($this->first->preparedMatching('SELECT 1')),
                    count($this->first->preparedMatching('SELECT 2')),
                ],
                [
                    count($this->second->preparedMatching('SELECT 1')),
                    count($this->second->preparedMatching('SELECT 2')),
                ],
            ],
        );
    }

    public function test_only_a_long_query_outside_of_a_transaction_runs_apart(): void
    {
        $apart = new RecordingPdo('sqlite::memory:');
        $subject = $this->connectionWith($apart);

        $subject->query(new SqlQuery('VALUES (1)'));
        $subject->query(new SqlQuery(
            'VALUES (2)',
            isLong: true,
        ));
        $subject->atomic(static fn() => $subject->query(new SqlQuery(
            'VALUES (3)',
            isLong: true,
        )));

        self::assertSame(
            [
                ['VALUES (1)', 'VALUES (3)'],
                ['VALUES (2)'],
            ],
            [
                $this->first->preparedMatching('VALUES ('),
                $apart->preparedMatching('VALUES ('),
            ],
        );
    }

    public function test_it_tells_which_queries_run_apart(): void
    {
        $subject = $this->connectionWith(new RecordingPdo('sqlite::memory:'));

        self::assertSame(
            [false, true],
            array_map(
                static fn(bool $isLong): bool => $subject->runsApart(new SqlQuery(
                    'VALUES (1)',
                    isLong: $isLong,
                )),
                [false, true],
            ),
        );
    }

    public function test_no_query_can_run_apart_inside_of_a_transaction(): void
    {
        $subject = $this->connectionWith(new RecordingPdo('sqlite::memory:'));

        self::assertSame(
            [true, false],
            [$subject->canReadApart(), $subject->atomic(static fn(): bool => $subject->canReadApart())],
        );
    }

    public function test_a_long_query_runs_like_any_other_where_nothing_is_kept_for_it(): void
    {
        $this->subject->query(new SqlQuery(
            'SELECT 1',
            isLong: true,
        ));

        self::assertFalse($this->subject->canReadApart());
        self::assertCount(
            1,
            $this->first->preparedMatching('SELECT 1'),
        );
    }

    public function test_it_hands_the_operation_the_providers_current_connection(): void
    {
        self::assertSame(
            $this->first,
            $this->subject->usingPdo(static fn(PDO $pdo): PDO => $pdo),
        );
    }

    /**
     * @param ?RecordingPdo $apart Where long queries run, for a directory made large enough to have them.
     */
    private function connectionWith(?RecordingPdo $apart = null): PdoConnection
    {
        $provider = new SharedPdoConnectionProvider(
            $this->first,
            fn(): RecordingPdo => $this->second,
        );
        $statements = $this->poolOver($provider);
        $longReads = null;

        if ($apart !== null) {
            $this->storeALargeDirectory();
            $longReads = new LongReads(
                $this->poolOver(new SharedPdoConnectionProvider($apart)),
                $statements,
            );
        }

        return new PdoConnection(
            $provider,
            $statements,
            new PdoTransactor(
                $provider,
                new SqliteDialect(),
                $this->errors,
                new ConnectionLoss(
                    $provider,
                    $this->errors,
                ),
            ),
            $longReads,
        );
    }

    private function storeALargeDirectory(): void
    {
        (new PdoSchema(
            new SqliteDialect(),
            $this->errors,
        ))->apply($this->first);
        $this->first->exec(<<<SQL
            INSERT INTO entries (entry_id, entry_uuid, lc_dn, dn, naming_context_id)
            VALUES (5000, 'uuid', 'dc=foo', 'dc=foo', 1)
            SQL);
        $this->first->forget();
    }

    private function poolOver(SharedPdoConnectionProvider $provider): PdoStatementPool
    {
        return new PdoStatementPool(
            $provider,
            $this->errors,
            new ConnectionLoss(
                $provider,
                $this->errors,
            ),
        );
    }
}
