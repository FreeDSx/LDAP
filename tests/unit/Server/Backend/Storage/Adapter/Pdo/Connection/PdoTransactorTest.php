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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\ConnectionLoss;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoTransactor;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageBusyException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageResourceExhaustedException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SharedPdoConnectionProvider;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\System\Clock\ExponentialBackoff;
use PDO;
use PDOException;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Pdo\DriverFailure;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;
use Tests\Support\FreeDSx\Ldap\Storage\FailingTransactionListener;
use Tests\Support\FreeDSx\Ldap\Storage\RecordingTransactionListener;

final class PdoTransactorTest extends TestCase
{
    private PdoTransactionDialectInterface&MockObject $dialect;

    private SharedPdoConnectionProvider $provider;

    private RecordingSleeper $sleeper;

    private PdoErrorFactory $errors;

    private PdoTransactor $subject;

    protected function setUp(): void
    {
        $this->dialect = $this->createMock(PdoTransactionDialectInterface::class);
        $this->provider = new SharedPdoConnectionProvider(new PDO('sqlite::memory:'));
        $this->sleeper = new RecordingSleeper();
        $this->errors = new PdoErrorFactory(PdoDriver::Sqlite);
        $this->subject = new PdoTransactor(
            $this->provider,
            $this->dialect,
            $this->errors,
            new ConnectionLoss(
                $this->provider,
                $this->errors,
            ),
            $this->sleeper,
            maxRetries: 3,
            backoff: new ExponentialBackoff(
                base: 0.001,
                max: 0.05,
                jitter: 0.0,
            ),
        );
    }

    public function test_a_lock_waited_for_in_vain_is_answered_as_busy_and_never_reissued(): void
    {
        $attempts = 0;
        $errors = new PdoErrorFactory(PdoDriver::Mysql);
        $subject = new PdoTransactor(
            $this->provider,
            $this->dialect,
            $errors,
            new ConnectionLoss(
                $this->provider,
                $errors,
            ),
            $this->sleeper,
        );

        $this->expectException(StorageBusyException::class);

        try {
            $subject->atomic(function () use (&$attempts): void {
                $attempts++;

                throw DriverFailure::of(1205);
            });
        } finally {
            self::assertSame(
                1,
                $attempts,
            );
        }
    }

    public function test_it_takes_no_listener_outside_a_transaction(): void
    {
        self::assertFalse($this->subject->listen(
            $this,
            new RecordingTransactionListener(),
        ));
    }

    public function test_a_listener_hears_just_before_and_just_after_the_commit(): void
    {
        $listener = new RecordingTransactionListener();
        $this->dialect->method('commit')->willReturnCallback(static function () use ($listener): void {
            $listener->heard[] = 'commit';
        });

        $this->subject->atomic(function () use ($listener): void {
            $this->subject->listen(
                $this,
                $listener,
            );
        });

        self::assertSame(
            ['beforeCommit', 'commit', 'afterCommit'],
            $listener->heard,
        );
    }

    public function test_a_listener_hears_only_the_rollback_of_a_failed_transaction(): void
    {
        $listener = new RecordingTransactionListener();

        try {
            $this->subject->atomic(function () use ($listener): void {
                $this->subject->listen(
                    $this,
                    $listener,
                );

                throw new RuntimeException('application failure');
            });
        } catch (RuntimeException) {
        }

        self::assertSame(
            ['afterRollback'],
            $listener->heard,
        );
    }

    public function test_a_listener_failing_before_the_commit_rolls_the_transaction_back(): void
    {
        $listener = new FailingTransactionListener();
        $this->dialect->expects(self::never())->method('commit');
        $this->dialect->expects(self::once())->method('rollBack');

        try {
            $this->subject->atomic(function () use ($listener): void {
                $this->subject->listen(
                    $this,
                    $listener,
                );
            });
            self::fail('The listener should have refused the commit.');
        } catch (RuntimeException) {
        }

        self::assertSame(
            ['afterRollback'],
            $listener->heard,
        );
    }

    public function test_a_listener_added_in_a_nested_transaction_waits_for_the_outermost_one(): void
    {
        $listener = new RecordingTransactionListener();
        $heardInside = null;

        $this->subject->atomic(function () use ($listener, &$heardInside): void {
            $this->subject->atomic(function () use ($listener): void {
                $this->subject->listen(
                    $this,
                    $listener,
                );
            });
            $heardInside = $listener->heard;
        });

        self::assertSame(
            [[], ['beforeCommit', 'afterCommit']],
            [$heardInside, $listener->heard],
        );
    }

    public function test_only_the_first_listener_per_key_is_kept(): void
    {
        $first = new RecordingTransactionListener();
        $second = new RecordingTransactionListener();

        $this->subject->atomic(function () use ($first, $second): void {
            $this->subject->listen(
                $this,
                $first,
            );
            $this->subject->listen(
                $this,
                $second,
            );
        });

        self::assertSame(
            [['beforeCommit', 'afterCommit'], []],
            [$first->heard, $second->heard],
        );
    }

    public function test_each_attempt_of_a_reissued_transaction_has_its_own_listener(): void
    {
        $listeners = [];

        $this->subject->atomic(function () use (&$listeners): void {
            $listener = new RecordingTransactionListener();
            $listeners[] = $listener;
            $this->subject->listen(
                $this,
                $listener,
            );

            if (count($listeners) === 1) {
                throw self::conflict();
            }
        });

        self::assertSame(
            [['afterRollback'], ['beforeCommit', 'afterCommit']],
            array_map(
                static fn(RecordingTransactionListener $listener): array => $listener->heard,
                $listeners,
            ),
        );
    }

    public function test_it_reissues_the_transaction_until_the_conflict_clears(): void
    {
        $attempts = 0;
        $this->subject->atomic(function () use (&$attempts): void {
            $attempts++;

            if ($attempts < 3) {
                throw self::conflict();
            }
        });

        self::assertSame(
            3,
            $attempts,
        );
        self::assertSame(
            [0.001, 0.002],
            $this->sleeper->durations,
        );
    }

    public function test_memory_exhaustion_at_commit_is_not_retried_and_preserves_the_failure_if_rollback_fails(): void
    {
        $failure = DriverFailure::of(7);
        $this->dialect->expects(self::once())->method('commit')->willThrowException($failure);
        $this->dialect->expects(self::once())->method('rollBack')->willThrowException(new PDOException('No transaction'));
        $this->dialect->method('isOutsideTransaction')->willReturn(false);

        try {
            $this->subject->atomic(static function (): void {});
            self::fail('Expected resource exhaustion.');
        } catch (StorageResourceExhaustedException $e) {
            self::assertSame(
                $failure,
                $e->getPrevious(),
            );
        }

        self::assertSame(
            [],
            $this->sleeper->durations,
        );
        self::assertTrue($this->provider->txState()->isReplaceable());
    }

    public function test_a_conflict_whose_rollback_runs_out_of_memory_fails_as_exhausted_without_a_retry(): void
    {
        $failure = DriverFailure::of(7);
        $this->dialect->expects(self::once())->method('rollBack')->willThrowException($failure);
        $this->dialect->method('isOutsideTransaction')->willReturn(false);

        try {
            $this->subject->atomic(static function (): void {
                throw self::conflict();
            });
        } catch (StorageResourceExhaustedException $e) {
            self::assertSame(
                $failure,
                $e->getPrevious(),
            );
        }

        self::assertSame(
            [],
            $this->sleeper->durations,
        );
        self::assertTrue($this->provider->txState()->isReplaceable());
    }

    public function test_a_connection_confirmed_outside_a_transaction_after_memory_exhaustion_is_kept(): void
    {
        $this->dialect->method('commit')->willThrowException(DriverFailure::of(7));
        $this->dialect->expects(self::once())->method('isOutsideTransaction')->willReturn(true);

        try {
            $this->subject->atomic(static function (): void {});
        } catch (StorageResourceExhaustedException) {
        }

        self::assertFalse($this->provider->txState()->isReplaceable());
    }

    public function test_a_transaction_another_failure_broke_is_still_checked_when_its_rollback_runs_out_of_memory(): void
    {
        $this->dialect->method('rollBack')->willThrowException(DriverFailure::of(7));
        $this->dialect->expects(self::once())->method('isOutsideTransaction')->willReturn(false);

        try {
            $this->subject->atomic(function (): void {
                $this->provider->txState()->markBroken(new RuntimeException('A savepoint could not be unwound.'));

                throw new RuntimeException('the original failure');
            });
        } catch (RuntimeException) {
        }

        self::assertTrue($this->provider->txState()->isReplaceable());
    }

    public function test_running_out_of_memory_in_a_nested_frame_is_checked_once_at_the_outermost_frame(): void
    {
        $this->dialect->expects(self::once())->method('isOutsideTransaction')->willReturn(true);

        try {
            $this->subject->atomic(function (): void {
                $this->subject->atomic(static function (): void {
                    throw DriverFailure::of(7);
                });
            });
        } catch (StorageResourceExhaustedException) {
        }

        self::assertFalse($this->provider->txState()->isReplaceable());
    }

    public function test_it_answers_busy_once_the_retry_budget_is_spent(): void
    {
        $attempts = 0;
        $conflict = self::conflict();

        try {
            $this->subject->atomic(function () use (&$attempts, $conflict): void {
                $attempts++;

                throw $conflict;
            });
        } catch (StorageBusyException $e) {
            self::assertSame(
                ResultCode::BUSY,
                $e->getCode(),
            );
            self::assertSame(
                $conflict,
                $e->getPrevious(),
            );
        }

        self::assertSame(
            4,
            $attempts,
        );
    }

    public function test_a_nested_transaction_hands_the_raw_conflict_to_the_outermost_one(): void
    {
        $caught = null;

        $this->subject->atomic(function () use (&$caught): void {
            try {
                $this->subject->atomic(static function (): void {
                    throw self::conflict();
                });
            } catch (PDOException $e) {
                $caught = $e;
            }
        });

        self::assertInstanceOf(
            PDOException::class,
            $caught,
        );
    }

    public function test_it_does_not_reissue_a_failure_the_database_does_not_report_as_a_conflict(): void
    {
        $attempts = 0;

        $this->expectException(PDOException::class);

        try {
            $this->subject->atomic(function () use (&$attempts): void {
                $attempts++;

                throw new PDOException('Syntax error');
            });
        } finally {
            self::assertSame(
                1,
                $attempts,
            );
            self::assertSame(
                [],
                $this->sleeper->durations,
            );
        }
    }

    public function test_a_lost_connection_is_answered_as_unavailable_and_never_reissued(): void
    {
        $attempts = 0;

        $this->expectException(StorageIoException::class);
        $this->expectExceptionCode(ResultCode::UNAVAILABLE);

        try {
            $this->subject->atomic(function () use (&$attempts): void {
                $attempts++;

                throw self::lostConnection();
            });
        } finally {
            self::assertSame(
                1,
                $attempts,
            );
            self::assertSame(
                [],
                $this->sleeper->durations,
            );
        }
    }

    public function test_the_transaction_after_a_lost_connection_runs_on_a_new_one(): void
    {
        $fresh = new PDO('sqlite::memory:');
        $provider = new SharedPdoConnectionProvider(
            new PDO('sqlite::memory:'),
            static fn(): PDO => $fresh,
        );
        $subject = new PdoTransactor(
            $provider,
            $this->dialect,
            $this->errors,
            new ConnectionLoss(
                $provider,
                $this->errors,
            ),
            $this->sleeper,
        );

        try {
            $subject->atomic(static function (): void {
                throw self::lostConnection();
            });
        } catch (StorageIoException) {
        }

        self::assertSame(
            $fresh,
            $subject->atomic(static fn(): PDO => $provider->get()),
        );
    }

    public function test_a_connection_lost_in_a_nested_transaction_is_replaced_once_the_outermost_one_ends(): void
    {
        $lost = new PDO('sqlite::memory:');
        $fresh = new PDO('sqlite::memory:');
        $provider = new SharedPdoConnectionProvider(
            $lost,
            static fn(): PDO => $fresh,
        );
        $subject = new PdoTransactor(
            $provider,
            $this->dialect,
            $this->errors,
            new ConnectionLoss(
                $provider,
                $this->errors,
            ),
            $this->sleeper,
        );
        $heldInside = null;

        $subject->atomic(static function () use ($subject, $provider, &$heldInside): void {
            try {
                $subject->atomic(static function (): void {
                    throw self::lostConnection();
                });
            } catch (StorageIoException) {
            }
            $heldInside = $provider->get();
        });

        self::assertSame(
            $lost,
            $heldInside,
        );
        self::assertSame(
            $fresh,
            $provider->get(),
        );
    }

    public function test_it_reissues_only_the_outermost_transaction(): void
    {
        $outer = 0;
        $inner = 0;

        try {
            $this->subject->atomic(function () use (&$outer, &$inner): void {
                $outer++;

                $this->subject->atomic(function () use (&$inner): void {
                    $inner++;

                    throw self::conflict();
                });
            });
        } catch (StorageBusyException) {
            // Expected once the budget is spent.
        }

        self::assertSame(
            4,
            $outer,
        );
        self::assertSame(
            4,
            $inner,
        );
    }

    public function test_it_keeps_the_original_failure_when_unwinding_also_fails(): void
    {
        $this->dialect->method('rollBack')
            ->willThrowException(new PDOException('SAVEPOINT sp_1 does not exist'));

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('the original failure');

        $this->subject->atomic(static function (): void {
            throw new RuntimeException('the original failure');
        });
    }

    public function test_it_does_not_reissue_a_non_database_failure(): void
    {
        $attempts = 0;

        $this->expectException(RuntimeException::class);

        try {
            $this->subject->atomic(function () use (&$attempts): void {
                $attempts++;

                throw new RuntimeException('application failure');
            });
        } finally {
            self::assertSame(
                1,
                $attempts,
            );
        }
    }

    public function test_it_surfaces_a_swallowed_nested_failure_from_the_outermost_transaction(): void
    {
        $subject = $this->subjectOverUnwindableSavepoint();

        $this->expectException(PDOException::class);
        $this->expectExceptionMessage('Deadlock found when trying to get lock');

        $subject->atomic(static function () use ($subject): void {
            try {
                $subject->atomic(static function (): void {
                    throw new PDOException('Deadlock found when trying to get lock');
                });
            } catch (PDOException) {
                // Swallowed here, but the transaction it destroyed cannot report success.
            }
        });
    }

    public function test_it_reissues_a_swallowed_nested_conflict(): void
    {
        $subject = $this->subjectOverUnwindableSavepoint();
        $attempts = 0;

        try {
            $subject->atomic(static function () use ($subject, &$attempts): void {
                $attempts++;

                try {
                    $subject->atomic(static function (): void {
                        throw self::conflict();
                    });
                } catch (PDOException) {
                }
            });
        } catch (StorageBusyException) {
            // Expected once the budget is spent.
        }

        self::assertSame(
            4,
            $attempts,
            'A conflict that destroyed the transaction must reach the retry loop, not be reported as success.',
        );
    }

    public function test_a_failed_begin_leaves_the_next_transaction_starting_fresh(): void
    {
        $begins = 0;
        $pdo = $this->pdoRunning(static function (string $sql) use (&$begins): void {
            if ($sql === 'BEGIN IMMEDIATE' && ++$begins === 1) {
                throw new RuntimeException('DB connection error');
            }
        });
        $subject = $this->subjectOver($pdo);

        try {
            $subject->atomic(static function (): void {});
            self::fail('Expected the failed begin to surface.');
        } catch (RuntimeException) {
            // Expected on the first begin.
        }
        // A depth left at one would open a savepoint here rather than a new transaction.
        $subject->atomic(static function (): void {});

        self::assertSame(
            2,
            $begins,
        );
    }

    public function test_a_failed_savepoint_surfaces_its_own_failure_and_unwinds_nothing_it_never_opened(): void
    {
        $executed = [];
        $pdo = $this->pdoRunning(static function (string $sql) use (&$executed): void {
            $executed[] = $sql;

            if ($sql === 'SAVEPOINT sp_1') {
                throw new RuntimeException('savepoint error');
            }
        });
        $subject = $this->subjectOver($pdo);

        try {
            $subject->atomic(static function () use ($subject): void {
                $subject->atomic(static function (): void {});
            });
            self::fail('Expected the savepoint failure to surface.');
        } catch (RuntimeException $e) {
            self::assertSame(
                'savepoint error',
                $e->getMessage(),
            );
        }

        self::assertNotContains(
            'ROLLBACK TO SAVEPOINT sp_1',
            $executed,
        );
    }

    public function test_a_failed_savepoint_rolls_the_outer_transaction_back_even_when_the_caller_swallows_it(): void
    {
        $executed = [];
        $pdo = $this->pdoRunning(static function (string $sql) use (&$executed): void {
            $executed[] = $sql;

            if ($sql === 'SAVEPOINT sp_1') {
                throw new RuntimeException('savepoint error');
            }
        });
        $subject = $this->subjectOver($pdo);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('savepoint error');

        try {
            $subject->atomic(static function () use ($subject): void {
                try {
                    $subject->atomic(static function (): void {});
                } catch (RuntimeException) {
                    // Swallowed here, but the transaction it broke cannot report success.
                }
            });
        } finally {
            self::assertNotContains(
                'COMMIT',
                $executed,
            );
            self::assertContains(
                'ROLLBACK',
                $executed,
            );
        }
    }

    public function test_a_broken_transaction_does_not_leak_into_the_next_one(): void
    {
        $savepoints = 0;
        $commits = 0;
        $pdo = $this->pdoRunning(static function (string $sql) use (&$savepoints, &$commits): void {
            if ($sql === 'SAVEPOINT sp_1' && ++$savepoints === 1) {
                throw new RuntimeException('savepoint error');
            }
            if ($sql === 'COMMIT') {
                $commits++;
            }
        });
        $subject = $this->subjectOver($pdo);

        try {
            $subject->atomic(static function () use ($subject): void {
                try {
                    $subject->atomic(static function (): void {});
                } catch (RuntimeException) {
                    // Swallowed, which breaks the outer transaction.
                }
            });
        } catch (RuntimeException) {
            // Expected, since the broken transaction rolls back.
        }
        $subject->atomic(static function (): void {});

        self::assertSame(
            1,
            $commits,
        );
    }

    /**
     * A connection that hands every statement it executes to the given callback, which throws to fail one.
     *
     * @param callable(string): void $onExec
     */
    private function pdoRunning(callable $onExec): PDO&MockObject
    {
        $pdo = $this->createMock(PDO::class);
        $pdo->method('exec')
            ->willReturnCallback(static function (string $sql) use ($onExec): int {
                $onExec($sql);

                return 0;
            });

        return $pdo;
    }

    /**
     * A transactor over the given connection that issues SQLite's real transaction statements.
     */
    private function subjectOver(PDO $pdo): PdoTransactor
    {
        $provider = new SharedPdoConnectionProvider($pdo);

        return new PdoTransactor(
            $provider,
            new SqliteDialect(),
            $this->errors,
            new ConnectionLoss(
                $provider,
                $this->errors,
            ),
            $this->sleeper,
        );
    }

    /**
     * A transactor whose savepoint cannot be rolled back, as when a deadlock has already discarded the transaction.
     */
    private function subjectOverUnwindableSavepoint(): PdoTransactor
    {
        /** @var PDO&MockObject $pdo */
        $pdo = $this->createMock(PDO::class);
        $pdo->method('exec')
            ->willReturnCallback(static function (string $sql): int {
                if (str_starts_with($sql, 'ROLLBACK TO SAVEPOINT')) {
                    throw new PDOException('Deadlock found when trying to get lock');
                }

                return 0;
            });
        $this->dialect->method('isOutsideTransaction')->willReturn(true);

        $provider = new SharedPdoConnectionProvider($pdo);

        return new PdoTransactor(
            $provider,
            $this->dialect,
            $this->errors,
            new ConnectionLoss(
                $provider,
                $this->errors,
            ),
            $this->sleeper,
            maxRetries: 3,
            backoff: new ExponentialBackoff(
                base: 0.001,
                max: 0.05,
                jitter: 0.0,
            ),
        );
    }

    /**
     * SQLite reports a write lock it waited out as busy, which leaves the transaction safe to reissue.
     */
    private static function conflict(): PDOException
    {
        return DriverFailure::of(
            5,
            'database is locked',
        );
    }

    private static function lostConnection(): PDOException
    {
        return DriverFailure::of(
            10,
            'disk I/O error',
        );
    }
}
