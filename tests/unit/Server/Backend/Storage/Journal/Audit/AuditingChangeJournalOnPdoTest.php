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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\ConnectionLoss;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoTransactor;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SharedPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Statement\PdoStatementPool;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit\AuditExporter;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit\AuditingChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit\SecretRedaction;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeRecord;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\PdoChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\PdoJournalGeneration;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use PDO;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Journal\Audit\CapturingAuditSink;
use Tests\Support\FreeDSx\Ldap\Pdo\DriverFailure;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;

final class AuditingChangeJournalOnPdoTest extends TestCase
{
    private CapturingAuditSink $sink;

    private PdoConnection $connection;

    private AuditingChangeJournal $subject;

    protected function setUp(): void
    {
        $pdo = new PDO('sqlite::memory:');
        $dialect = new SqliteDialect();
        $errors = new PdoErrorFactory(PdoDriver::Sqlite);
        (new PdoSchema(
            $dialect,
            $errors,
        ))->apply($pdo);
        $provider = new SharedPdoConnectionProvider($pdo);
        $connectionLoss = new ConnectionLoss(
            $provider,
            $errors,
        );
        $this->connection = new PdoConnection(
            $provider,
            new PdoStatementPool(
                $provider,
                $errors,
                $connectionLoss,
            ),
            new PdoTransactor(
                $provider,
                $dialect,
                $errors,
                $connectionLoss,
                new RecordingSleeper(),
            ),
        );
        $this->sink = new CapturingAuditSink();
        $this->subject = new AuditingChangeJournal(
            new PdoChangeJournal(
                $this->connection,
                $dialect,
                new PdoJournalGeneration(
                    $dialect,
                    $this->connection,
                ),
            ),
            new AuditExporter(
                $this->sink,
                new SecretRedaction(new Schema()),
            ),
            $this->connection,
        );
    }

    public function test_records_of_a_rolled_back_savepoint_are_never_sent(): void
    {
        $this->connection->atomic(function (): void {
            $this->subject->append($this->change('cn=a,dc=example,dc=com'));

            try {
                $this->connection->atomic(function (): void {
                    $this->subject->append($this->change('cn=b,dc=example,dc=com'));

                    throw new RuntimeException('application failure');
                });
            } catch (RuntimeException) {
            }
            $this->subject->append($this->change('cn=c,dc=example,dc=com'));
        });

        self::assertSame(
            [
                [1, 'cn=a,dc=example,dc=com'],
                [2, 'cn=c,dc=example,dc=com'],
            ],
            $this->sent(),
        );
    }

    public function test_a_rolled_back_transaction_sends_nothing_and_its_seq_is_sent_once_by_the_next(): void
    {
        try {
            $this->connection->atomic(function (): void {
                $this->subject->append($this->change('cn=a,dc=example,dc=com'));

                throw new RuntimeException('application failure');
            });
        } catch (RuntimeException) {
        }
        $this->connection->atomic(function (): void {
            $this->subject->append($this->change('cn=b,dc=example,dc=com'));
        });

        self::assertSame(
            [[1, 'cn=b,dc=example,dc=com']],
            $this->sent(),
        );
    }

    public function test_a_reissued_transaction_sends_its_records_once(): void
    {
        $attempts = 0;

        $this->connection->atomic(function () use (&$attempts): void {
            $this->subject->append($this->change('cn=a,dc=example,dc=com'));

            if (++$attempts === 1) {
                throw DriverFailure::of(
                    5,
                    'database is locked',
                );
            }
        });

        self::assertSame(
            [[1, 'cn=a,dc=example,dc=com']],
            $this->sent(),
        );
    }

    public function test_records_appended_outside_a_transaction_are_sent_at_once(): void
    {
        $this->subject->appendAll([
            $this->change('cn=a,dc=example,dc=com'),
            $this->change('cn=b,dc=example,dc=com'),
        ]);

        self::assertSame(
            [
                [1, 'cn=a,dc=example,dc=com'],
                [2, 'cn=b,dc=example,dc=com'],
            ],
            $this->sent(),
        );
    }

    /**
     * @return list<array{int, string}>
     */
    private function sent(): array
    {
        return array_map(
            static fn(ChangeRecord $record): array => [
                $record->seq,
                $record->change->dn->toString(),
            ],
            $this->sink->written,
        );
    }

    private function change(string $dn): PendingChange
    {
        return new PendingChange(
            changeType: ChangeType::Add,
            dn: new Dn($dn),
            entryUuid: '11111111-1111-4111-8111-111111111111',
            authzId: AuthzId::anonymous(),
        );
    }
}
