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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit\AuditExporter;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit\AuditingChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit\SecretRedaction;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeRecord;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ReplicaId;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Journal\Audit\CapturingAuditSink;
use Tests\Support\FreeDSx\Ldap\Journal\Audit\FailingAuditSink;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Storage\AppendingTransactionListener;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class AuditingChangeJournalTest extends TestCase
{
    private CapturingAuditSink $sink;

    private InMemoryStorage $storage;

    private SecretRedaction $secrets;

    private AuditingChangeJournal $subject;

    protected function setUp(): void
    {
        $this->sink = new CapturingAuditSink();
        $this->secrets = new SecretRedaction(new Schema());
        $this->storage = EntryFixture::inMemoryStorage();
        $this->subject = new AuditingChangeJournal(
            new InMemoryChangeJournal(
                new ReplicaId('node-a'),
                transactions: $this->storage,
            ),
            new AuditExporter(
                $this->sink,
                $this->secrets,
            ),
            $this->storage,
        );
    }

    public function test_wrap_decorates_the_journal_when_the_config_carries_a_sink(): void
    {
        $wrapped = AuditingChangeJournal::wrap(
            new InMemoryChangeJournal(),
            new ChangeJournalConfig(auditSink: new CapturingAuditSink()),
            $this->secrets,
        );

        self::assertInstanceOf(
            AuditingChangeJournal::class,
            $wrapped,
        );
    }

    public function test_wrap_returns_the_journal_untouched_without_a_sink(): void
    {
        $journal = new InMemoryChangeJournal();

        self::assertSame(
            $journal,
            AuditingChangeJournal::wrap(
                $journal,
                new ChangeJournalConfig(),
                $this->secrets,
            ),
        );
    }

    public function test_a_record_appended_outside_a_transaction_is_sent_at_once(): void
    {
        $record = $this->subject->append($this->change('cn=a,dc=example,dc=com'));

        self::assertSame(
            [$record],
            $this->sink->written,
        );
    }

    public function test_every_record_of_a_batch_is_sent_in_order(): void
    {
        $records = $this->subject->appendAll([
            $this->change('cn=a,dc=example,dc=com'),
            $this->change('cn=b,dc=example,dc=com'),
        ]);

        self::assertSame(
            $records,
            $this->sink->written,
        );
    }

    public function test_records_are_sent_only_once_their_transaction_commits(): void
    {
        $sentBeforeCommit = null;

        $this->storage->atomic(function () use (&$sentBeforeCommit): void {
            $this->subject->append($this->change('cn=a,dc=example,dc=com'));
            $this->subject->append($this->change('cn=b,dc=example,dc=com'));
            $sentBeforeCommit = count($this->sink->written);
        });

        self::assertSame(
            [0, [1, 2]],
            [$sentBeforeCommit, $this->sentSeqs()],
        );
    }

    public function test_a_rolled_back_transaction_sends_nothing_and_its_seq_is_sent_once_by_the_next(): void
    {
        try {
            $this->storage->atomic(function (): void {
                $this->subject->append($this->change('cn=a,dc=example,dc=com'));

                throw new RuntimeException('application failure');
            });
        } catch (RuntimeException) {
        }
        $this->storage->atomic(function (): void {
            $this->subject->append($this->change('cn=b,dc=example,dc=com'));
        });

        self::assertSame(
            ['cn=b,dc=example,dc=com'],
            array_map(
                static fn(ChangeRecord $record): string => $record->change->dn->toString(),
                $this->sink->written,
            ),
        );
        self::assertSame(
            [1],
            $this->sentSeqs(),
        );
    }

    public function test_a_record_journaled_after_the_commit_is_not_sent_again_with_the_transaction(): void
    {
        $this->storage->atomic(function (): void {
            $this->storage->listen(
                $this,
                new AppendingTransactionListener(
                    $this->subject,
                    $this->change('cn=b,dc=example,dc=com'),
                ),
            );
            $this->subject->append($this->change('cn=a,dc=example,dc=com'));
        });

        self::assertSame(
            [2, 1],
            $this->sentSeqs(),
        );
    }

    public function test_a_sink_failure_is_recorded_with_its_seq_and_the_record_is_still_journaled(): void
    {
        $logger = new RecordingLogger();
        $journal = new AuditingChangeJournal(
            new InMemoryChangeJournal(),
            new AuditExporter(
                new FailingAuditSink(),
                $this->secrets,
                new EventLogger(
                    $logger,
                    EventLogPolicy::default(),
                ),
            ),
        );

        $journal->append($this->change('cn=a,dc=example,dc=com'));

        self::assertSame(
            [1],
            $logger->valuesOf(
                ServerEvent::AuditWriteFailed,
                EventContext::SEQ,
            ),
        );
        self::assertSame(
            1,
            $journal->latestSeq(),
        );
    }

    public function test_read_latest_seq_and_prune_delegate_to_the_inner_journal(): void
    {
        $this->subject->append($this->change('cn=a,dc=example,dc=com'));
        $this->subject->append($this->change('cn=b,dc=example,dc=com'));
        $this->subject->append($this->change('cn=c,dc=example,dc=com'));

        self::assertSame(
            3,
            $this->subject->latestSeq(),
        );
        self::assertSame(
            [2],
            array_map(
                static fn(ChangeRecord $record): int => $record->seq,
                iterator_to_array($this->subject->read(
                    1,
                    3,
                    1,
                )),
            ),
        );

        $this->subject->prune(new RetentionPolicy(maxRecords: 1));

        self::assertCount(
            1,
            iterator_to_array($this->subject->read()),
        );
    }

    /**
     * @return list<int>
     */
    private function sentSeqs(): array
    {
        return array_map(
            static fn(ChangeRecord $record): int => $record->seq,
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
