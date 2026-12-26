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

use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoTransactionDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\InMemoryPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageResourceExhaustedException;
use PDO;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\DriverFailure;

final class InMemoryPdoConnectionProviderTest extends TestCase
{
    private PDO $pdo;

    private PdoTransactionDialectInterface&MockObject $dialect;

    private InMemoryPdoConnectionProvider $subject;

    protected function setUp(): void
    {
        $this->pdo = new PDO('sqlite::memory:');
        $this->dialect = $this->createMock(PdoTransactionDialectInterface::class);
        $this->subject = new InMemoryPdoConnectionProvider(
            $this->pdo,
            $this->dialect,
        );
    }

    public function test_a_transaction_not_confirmed_closed_answers_unavailable_until_a_later_check_confirms_it(): void
    {
        $rollBackFailure = DriverFailure::of(7);
        $this->dialect->method('rollBack')->willThrowException($rollBackFailure);
        $this->dialect->method('isOutsideTransaction')->willReturnOnConsecutiveCalls(
            false,
            true,
        );
        self::leaveUnconfirmed($this->subject);

        try {
            $this->subject->get();
            self::fail('Expected the unconfirmed connection to be refused.');
        } catch (StorageIoException $e) {
            self::assertSame(
                [ResultCode::UNAVAILABLE, $rollBackFailure],
                [$e->getCode(), $e->getPrevious()],
            );
        }

        self::assertSame(
            $this->pdo,
            $this->subject->get(),
        );
    }

    public function test_recovering_rolls_back_in_place_and_keeps_what_was_committed(): void
    {
        $pdo = new PDO('sqlite::memory:');
        $pdo->exec('CREATE TABLE t (v INTEGER)');
        $pdo->exec('INSERT INTO t VALUES (1)');
        $subject = new InMemoryPdoConnectionProvider(
            $pdo,
            new SqliteDialect(),
        );
        $pdo->exec('BEGIN');
        $pdo->exec('INSERT INTO t VALUES (2)');
        self::leaveUnconfirmed($subject);

        self::assertSame(
            $pdo,
            $subject->get(),
        );
        $count = $pdo->query('SELECT COUNT(*) FROM t');
        self::assertNotFalse($count);
        self::assertSame(
            1,
            $count->fetchColumn(),
        );
    }

    public function test_a_read_apart_uses_the_only_connection(): void
    {
        self::assertSame(
            $this->pdo,
            $this->subject->apart(fn(): PDO => $this->subject->get()),
        );
    }

    /**
     * Leaves the state the transactor does when it cannot confirm a broken transaction closed.
     */
    private static function leaveUnconfirmed(InMemoryPdoConnectionProvider $subject): void
    {
        $state = $subject->txState();
        $state->markBroken(new StorageResourceExhaustedException(DriverFailure::of(7)));
        $state->lost = true;
    }
}
