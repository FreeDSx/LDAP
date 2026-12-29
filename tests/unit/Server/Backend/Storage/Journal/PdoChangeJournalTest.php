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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Journal;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\ConnectionLoss;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Statement\PdoStatementPool;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoTransactor;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SharedPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\ImmediateWriterQueue;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriterQueueInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeRecord;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\JournalPosition;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\PdoChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\PdoJournalGeneration;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ReplicaId;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use PDO;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Backend\Storage\RecordingWriterQueue;
use Tests\Support\FreeDSx\Ldap\Pdo\RecordingPdo;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\CallbackSleeper;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;

use function array_fill;

final class PdoChangeJournalTest extends TestCase
{
    private const UUID = '11111111-1111-4111-8111-111111111111';

    private PdoChangeJournal $subject;

    private FrozenClock $clock;

    private PDO $pdo;

    private ?ThrowawaySqliteDatabase $database = null;

    private ?ThrowawaySqliteDatabase $copy = null;

    protected function setUp(): void
    {
        $this->clock = FrozenClock::fromString('2025-05-15T12:00:00');
        $this->pdo = new PDO('sqlite::memory:');
        $this->subject = $this->journalOn($this->pdo);
    }

    protected function tearDown(): void
    {
        $this->database?->drop();
        $this->copy?->drop();
    }

    public function test_it_allocates_strictly_increasing_seq_numbers(): void
    {
        $first = $this->subject->append($this->change('cn=a,dc=example,dc=com'));
        $second = $this->subject->append($this->change('cn=b,dc=example,dc=com'));
        $third = $this->subject->append($this->change('cn=c,dc=example,dc=com'));

        self::assertSame(
            1,
            $first->seq,
        );
        self::assertSame(
            2,
            $second->seq,
        );
        self::assertSame(
            3,
            $third->seq,
        );
    }

    public function test_appending_several_changes_allocates_consecutive_seqs_after_the_last(): void
    {
        $this->subject->append($this->change('cn=a,dc=example,dc=com'));

        $records = $this->subject->appendAll([
            $this->change('cn=b,dc=example,dc=com'),
            $this->change('cn=c,dc=example,dc=com'),
        ]);

        self::assertSame(
            [2, 3],
            array_map(
                static fn(ChangeRecord $record): int => $record->seq,
                $records,
            ),
        );
        self::assertSame(
            3,
            $this->subject->latestSeq(),
        );
    }

    public function test_appending_more_changes_than_one_insert_holds_keeps_every_one_in_order(): void
    {
        $changes = array_map(
            fn(int $i): PendingChange => $this->change("cn=c{$i},dc=example,dc=com"),
            range(
                1,
                200,
            ),
        );

        $this->subject->appendAll($changes);

        self::assertSame(
            array_map(
                static fn(PendingChange $change): string => $change->dn->toString(),
                $changes,
            ),
            array_map(
                static fn(ChangeRecord $record): string => $record->change->dn->toString(),
                iterator_to_array(
                    $this->subject->read(),
                    false,
                ),
            ),
        );
    }

    public function test_appending_no_changes_allocates_nothing(): void
    {
        self::assertSame(
            [],
            $this->subject->appendAll([]),
        );
        self::assertSame(
            0,
            $this->subject->latestSeq(),
        );
    }

    public function test_latest_seq_is_zero_until_anything_is_appended(): void
    {
        self::assertSame(
            0,
            $this->subject->latestSeq(),
        );

        $this->subject->append($this->change('cn=a,dc=example,dc=com'));

        self::assertSame(
            1,
            $this->subject->latestSeq(),
        );
    }

    public function test_read_returns_only_records_after_the_given_seq(): void
    {
        $this->subject->append($this->change('cn=a,dc=example,dc=com'));
        $this->subject->append($this->change('cn=b,dc=example,dc=com'));
        $this->subject->append($this->change('cn=c,dc=example,dc=com'));

        $seqs = array_map(
            static fn(ChangeRecord $record): int => $record->seq,
            iterator_to_array($this->subject->read(1)),
        );

        self::assertSame(
            [2, 3],
            $seqs,
        );
    }

    public function test_read_returns_records_through_a_seq_and_at_most_the_limit(): void
    {
        foreach (['a', 'b', 'c', 'd', 'e'] as $cn) {
            $this->subject->append($this->change("cn={$cn},dc=example,dc=com"));
        }

        self::assertSame(
            [2, 3],
            $this->seqsOf($this->subject->read(
                1,
                4,
                2,
            )),
        );
        self::assertSame(
            [2, 3, 4],
            $this->seqsOf($this->subject->read(
                1,
                4,
            )),
        );
    }

    public function test_read_through_a_seq_not_past_the_start_returns_nothing(): void
    {
        $this->subject->append($this->change('cn=a,dc=example,dc=com'));
        $this->subject->append($this->change('cn=b,dc=example,dc=com'));

        self::assertSame(
            [],
            $this->seqsOf($this->subject->read(
                2,
                2,
            )),
        );
    }

    public function test_it_round_trips_a_delete_record_with_a_pre_image(): void
    {
        $preImage = Entry::fromArray(
            'cn=a,dc=example,dc=com',
            ['cn' => ['a'], 'sn' => ['Doe']],
        );
        $this->subject->append(new PendingChange(
            changeType: ChangeType::Delete,
            dn: new Dn('cn=a,dc=example,dc=com'),
            entryUuid: self::UUID,
            authzId: AuthzId::fromDn(new Dn('cn=admin,dc=example,dc=com')),
            preImage: $preImage,
        ));

        $records = iterator_to_array($this->subject->read());
        self::assertCount(
            1,
            $records,
        );
        $record = $records[0];

        self::assertSame(
            ChangeType::Delete,
            $record->change->changeType,
        );
        self::assertSame(
            'cn=a,dc=example,dc=com',
            $record->change->dn->toString(),
        );
        self::assertSame(
            self::UUID,
            $record->change->entryUuid,
        );
        self::assertSame(
            'dn:cn=admin,dc=example,dc=com',
            $record->change->authzId->toString(),
        );
        self::assertTrue($record->origin->equals(new ReplicaId('node-a')));
        self::assertEquals(
            $this->clock->now(),
            $record->createdAt,
        );
        self::assertNotNull($record->change->preImage);
        self::assertSame(
            ['cn' => ['a'], 'sn' => ['Doe']],
            $record->change->preImage->toArray(),
        );
    }

    public function test_the_record_cap_keeps_only_the_newest_records(): void
    {
        for ($i = 0; $i < 5; $i++) {
            $this->subject->append($this->change("cn={$i},dc=example,dc=com"));
        }

        $removed = $this->subject->prune(new RetentionPolicy(maxRecords: 2));

        $seqs = array_map(
            static fn(ChangeRecord $record): int => $record->seq,
            iterator_to_array($this->subject->read()),
        );
        self::assertSame(
            3,
            $removed,
        );
        self::assertSame(
            [4, 5],
            $seqs,
        );
    }

    public function test_a_long_prune_pauses_between_transactions(): void
    {
        $sleeper = new RecordingSleeper();
        $journal = $this->journalOn(
            new PDO('sqlite::memory:'),
            $sleeper,
        );
        $this->fill(
            $journal,
            4_501,
        );

        $removed = $journal->prune(new RetentionPolicy(maxRecords: 1));

        self::assertSame(
            4_500,
            $removed,
        );
        self::assertCount(
            3,
            $sleeper->durations,
        );
        self::assertSame(
            [4_501],
            $this->seqsOf($journal->read()),
        );
    }

    public function test_a_long_prune_takes_its_turn_among_the_writes_for_each_transaction(): void
    {
        $writes = new RecordingWriterQueue();
        $journal = $this->journalOn(
            new PDO('sqlite::memory:'),
            writes: $writes,
        );
        $this->fill(
            $journal,
            4_501,
        );

        $journal->prune(new RetentionPolicy(maxRecords: 1));

        self::assertSame(
            3,
            $writes->runs,
        );
    }

    public function test_a_prune_that_stops_halfway_keeps_a_floor_that_matches_what_is_left(): void
    {
        $journal = $this->journalOn(
            new PDO('sqlite::memory:'),
            new CallbackSleeper(static fn() => throw new RuntimeException('stopped')),
        );
        $this->fill(
            $journal,
            2_000,
        );
        $newestRemoved = $journal->head();
        $this->fill(
            $journal,
            1_000,
        );

        try {
            $journal->prune(new RetentionPolicy(maxRecords: 1));
            self::fail('The prune was not stopped.');
        } catch (RuntimeException) {
        }

        self::assertTrue($journal->recognizes($newestRemoved));
        self::assertTrue($journal->retainsSince($newestRemoved->seq));
        self::assertFalse($journal->retainsSince($newestRemoved->seq - 1));
    }

    public function test_a_change_recorded_during_a_prune_is_kept(): void
    {
        $journal = null;
        $journal = $this->journalOn(
            new PDO('sqlite::memory:'),
            new CallbackSleeper(function () use (&$journal): void {
                $journal?->append($this->change('cn=meanwhile,dc=example,dc=com'));
            }),
        );
        $this->fill(
            $journal,
            10,
        );
        $this->clock->setTo($this->clock->now()->modify('+10 seconds'));

        $removed = $journal->prune(new RetentionPolicy(maxAgeSeconds: 5));

        self::assertSame(
            10,
            $removed,
        );
        self::assertSame(
            [11],
            $this->seqsOf($journal->read()),
        );
    }

    public function test_the_stricter_of_both_limits_applies(): void
    {
        $this->fill(
            $this->subject,
            3,
        );
        $this->clock->setTo($this->clock->now()->modify('+10 seconds'));
        $this->fill(
            $this->subject,
            3,
        );

        $this->subject->prune(new RetentionPolicy(
            maxRecords: 5,
            maxAgeSeconds: 5,
        ));
        self::assertSame(
            [4, 5, 6],
            $this->seqsOf($this->subject->read()),
        );

        $this->subject->prune(new RetentionPolicy(
            maxRecords: 1,
            maxAgeSeconds: 5,
        ));
        self::assertSame(
            [6],
            $this->seqsOf($this->subject->read()),
        );
    }

    public function test_the_age_window_drops_records_older_than_the_horizon(): void
    {
        $this->subject->append($this->change('cn=old,dc=example,dc=com'));
        $this->clock->setTo($this->clock->now()->modify('+10 seconds'));
        $this->subject->append($this->change('cn=new,dc=example,dc=com'));

        $removed = $this->subject->prune(new RetentionPolicy(maxAgeSeconds: 5));

        $entryDNs = array_map(
            static fn(ChangeRecord $record): string => $record->change->dn->toString(),
            iterator_to_array($this->subject->read()),
        );
        self::assertSame(
            1,
            $removed,
        );
        self::assertSame(
            ['cn=new,dc=example,dc=com'],
            $entryDNs,
        );
    }

    public function test_the_age_window_keeps_a_record_a_lower_seq_outlived(): void
    {
        $this->subject->append($this->change('cn=a,dc=example,dc=com'));
        // A writer that waited on the sequence row gets a later seq with an earlier stamp.
        $this->clock->setTo($this->clock->now()->modify('+10 seconds'));
        $this->subject->append($this->change('cn=late-stamp,dc=example,dc=com'));
        $this->clock->setTo($this->clock->now()->modify('-10 seconds'));
        $this->subject->append($this->change('cn=older-than-its-predecessor,dc=example,dc=com'));
        $this->clock->setTo($this->clock->now()->modify('+10 seconds'));
        $this->subject->append($this->change('cn=b,dc=example,dc=com'));

        $this->subject->prune(new RetentionPolicy(maxAgeSeconds: 5));

        // Seq 3 is older than the cutoff, but seq 2 outlived it, so removing it would leave a gap MIN(seq) hides.
        $seqs = array_map(
            static fn(ChangeRecord $record): int => $record->seq,
            iterator_to_array($this->subject->read()),
        );
        self::assertSame(
            [2, 3, 4],
            $seqs,
        );
    }

    public function test_the_age_window_drops_a_whole_prefix_rather_than_a_record_inside_it(): void
    {
        $this->subject->append($this->change('cn=a,dc=example,dc=com'));
        $this->clock->setTo($this->clock->now()->modify('+10 seconds'));
        $this->subject->append($this->change('cn=late-stamp,dc=example,dc=com'));
        $this->clock->setTo($this->clock->now()->modify('-10 seconds'));
        $this->subject->append($this->change('cn=older-than-its-predecessor,dc=example,dc=com'));
        $this->clock->setTo($this->clock->now()->modify('+30 seconds'));
        $this->subject->append($this->change('cn=b,dc=example,dc=com'));

        $removed = $this->subject->prune(new RetentionPolicy(maxAgeSeconds: 5));

        $seqs = array_map(
            static fn(ChangeRecord $record): int => $record->seq,
            iterator_to_array($this->subject->read()),
        );
        self::assertSame(
            3,
            $removed,
        );
        self::assertSame(
            [4],
            $seqs,
        );
    }

    public function test_the_seq_counter_survives_a_full_prune_and_keeps_climbing(): void
    {
        $this->subject->append($this->change('cn=a,dc=example,dc=com'));
        $this->subject->append($this->change('cn=b,dc=example,dc=com'));
        $this->subject->append($this->change('cn=c,dc=example,dc=com'));
        $this->clock->setTo($this->clock->now()->modify('+10 seconds'));

        // Age out every record: an empty table has no MAX(seq), so latestSeq() can only come from the counter.
        $removed = $this->subject->prune(new RetentionPolicy(maxAgeSeconds: 5));

        self::assertSame(
            3,
            $removed,
        );
        self::assertSame(
            3,
            $this->subject->latestSeq(),
        );
        self::assertSame(
            4,
            $this->subject->append($this->change('cn=d,dc=example,dc=com'))->seq,
        );
    }

    public function test_a_cookie_below_the_pruned_floor_has_lapsed(): void
    {
        for ($i = 0; $i < 5; $i++) {
            $this->subject->append($this->change("cn={$i},dc=example,dc=com"));
        }
        $this->subject->prune(new RetentionPolicy(maxRecords: 2));

        self::assertTrue($this->subject->retainsSince(3));
        self::assertFalse($this->subject->retainsSince(2));
    }

    public function test_a_fully_pruned_journal_only_retains_a_caught_up_cookie(): void
    {
        $this->subject->append($this->change('cn=a,dc=example,dc=com'));
        $this->subject->append($this->change('cn=b,dc=example,dc=com'));
        $this->clock->setTo($this->clock->now()->modify('+10 seconds'));
        $this->subject->prune(new RetentionPolicy(maxAgeSeconds: 5));

        self::assertFalse($this->subject->retainsSince(1));
        self::assertTrue($this->subject->retainsSince(2));
    }

    public function test_the_head_is_the_start_until_anything_is_appended(): void
    {
        self::assertEquals(
            JournalPosition::start(),
            $this->subject->head(),
        );
    }

    public function test_the_head_carries_the_token_of_the_newest_record(): void
    {
        $this->subject->append($this->change('cn=a,dc=example,dc=com'));
        $newest = $this->subject->append($this->change('cn=b,dc=example,dc=com'));

        self::assertEquals(
            new JournalPosition(
                2,
                $newest->token,
            ),
            $this->subject->head(),
        );
    }

    public function test_it_reads_back_the_token_each_record_was_stamped_with(): void
    {
        $appended = $this->subject->append($this->change('cn=a,dc=example,dc=com'));

        self::assertSame(
            [$appended->token],
            array_map(
                static fn(ChangeRecord $record): string => $record->token,
                iterator_to_array($this->subject->read()),
            ),
        );
    }

    public function test_it_recognizes_every_position_it_gave_out(): void
    {
        $positions = [$this->subject->head()];

        for ($i = 0; $i < 3; $i++) {
            $this->subject->append($this->change("cn={$i},dc=example,dc=com"));
            $positions[] = $this->subject->head();
        }

        foreach ($positions as $position) {
            self::assertTrue($this->subject->recognizes($position));
        }
    }

    public function test_it_does_not_recognize_a_seq_with_another_token(): void
    {
        $this->subject->append($this->change('cn=a,dc=example,dc=com'));

        self::assertFalse($this->subject->recognizes(new JournalPosition(
            1,
            'another-token',
        )));
    }

    public function test_it_does_not_recognize_a_position_past_its_head(): void
    {
        $this->subject->append($this->change('cn=a,dc=example,dc=com'));

        self::assertFalse($this->subject->recognizes(new JournalPosition(
            2,
            'a-token',
        )));
    }

    public function test_it_recognizes_the_newest_pruned_record_but_not_one_before_it(): void
    {
        $positions = [];

        for ($i = 0; $i < 5; $i++) {
            $this->subject->append($this->change("cn={$i},dc=example,dc=com"));
            $positions[] = $this->subject->head();
        }
        $this->subject->prune(new RetentionPolicy(maxRecords: 2));

        self::assertTrue($this->subject->recognizes($positions[2]));
        self::assertFalse($this->subject->recognizes($positions[1]));
    }

    public function test_a_fully_pruned_journal_still_recognizes_its_head(): void
    {
        $this->subject->append($this->change('cn=a,dc=example,dc=com'));
        $this->subject->append($this->change('cn=b,dc=example,dc=com'));
        $head = $this->subject->head();
        $this->clock->setTo($this->clock->now()->modify('+10 seconds'));
        $this->subject->prune(new RetentionPolicy(maxAgeSeconds: 5));

        self::assertEquals(
            $head,
            $this->subject->head(),
        );
        self::assertTrue($this->subject->recognizes($head));
    }

    public function test_a_database_restored_from_a_copy_does_not_recognize_the_history_it_lost(): void
    {
        $this->database = ThrowawaySqliteDatabase::create();
        $this->copy = ThrowawaySqliteDatabase::create();
        $journal = $this->journalOn($this->database->connect());
        $generation = $journal->generation();
        $journal->append($this->change('cn=a,dc=example,dc=com'));
        copy(
            $this->database->path,
            $this->copy->path,
        );
        $journal->append($this->change('cn=lost,dc=example,dc=com'));
        $lost = $journal->head();

        $restored = $this->journalOn($this->copy->connect());
        $restored->append($this->change('cn=after-the-restore,dc=example,dc=com'));

        self::assertSame(
            $lost->seq,
            $restored->head()->seq,
        );
        self::assertSame(
            $generation,
            $restored->generation(),
        );
        self::assertFalse($restored->recognizes($lost));
    }

    public function test_appending_within_an_open_transaction_does_not_nest_a_savepoint(): void
    {
        $pdo = new RecordingPdo('sqlite::memory:');
        $dialect = new SqliteDialect();
        (new PdoSchema(
            $dialect,
            new PdoErrorFactory(PdoDriver::Sqlite),
        ))->apply($pdo);
        $connection = $this->connectionOn(
            $pdo,
            $dialect,
        );
        $journal = new PdoChangeJournal(
            $connection,
            $dialect,
            new PdoJournalGeneration(
                $dialect,
                $connection,
            ),
            new ReplicaId('node-a'),
            $this->clock,
        );

        $connection->atomic(static function () use ($journal): void {
            $journal->append(new PendingChange(
                changeType: ChangeType::Add,
                dn: new Dn('cn=a,dc=example,dc=com'),
                entryUuid: self::UUID,
                authzId: AuthzId::anonymous(),
            ));
        });

        self::assertSame(
            [],
            $pdo->executedMatching('SAVEPOINT'),
        );
        self::assertCount(
            1,
            iterator_to_array($journal->read()),
        );
    }

    public function test_the_generation_is_minted_once_and_stable_for_the_same_database(): void
    {
        $first = $this->subject->generation();

        self::assertNotSame(
            '',
            $first,
        );
        self::assertSame(
            $first,
            $this->subject->generation(),
        );
        self::assertSame(
            $first,
            $this->journalOn($this->pdo)->generation(),
        );
    }

    public function test_the_generation_takes_its_turn_among_the_writes_only_to_be_minted(): void
    {
        $writes = new RecordingWriterQueue();
        $journal = $this->journalOn(
            new PDO('sqlite::memory:'),
            writes: $writes,
        );

        $journal->generation();
        $journal->generation();

        self::assertSame(
            1,
            $writes->runs,
        );
    }

    public function test_a_rebuilt_database_does_not_reuse_the_generation_it_replaced(): void
    {
        $original = $this->subject->generation();

        $rebuilt = $this->journalOn(new PDO('sqlite::memory:'));

        self::assertNotSame(
            $original,
            $rebuilt->generation(),
        );
    }

    private function fill(
        PdoChangeJournal $journal,
        int $records,
    ): void {
        $journal->appendAll(array_fill(
            0,
            $records,
            $this->change('cn=a,dc=example,dc=com'),
        ));
    }

    private function journalOn(
        PDO $pdo,
        SleeperInterface $sleeper = new RecordingSleeper(),
        WriterQueueInterface $writes = new ImmediateWriterQueue(),
    ): PdoChangeJournal {
        $dialect = new SqliteDialect();
        (new PdoSchema(
            $dialect,
            new PdoErrorFactory(PdoDriver::Sqlite),
        ))->apply($pdo);
        $connection = $this->connectionOn(
            $pdo,
            $dialect,
        );

        return new PdoChangeJournal(
            $connection,
            $dialect,
            new PdoJournalGeneration(
                $dialect,
                $connection,
                $writes,
            ),
            new ReplicaId('node-a'),
            $this->clock,
            $sleeper,
            $writes,
        );
    }

    private function connectionOn(
        PDO $pdo,
        SqliteDialect $dialect,
    ): PdoConnection {
        $provider = new SharedPdoConnectionProvider($pdo);
        $errors = new PdoErrorFactory(PdoDriver::Sqlite);
        $connectionLoss = new ConnectionLoss(
            $provider,
            $errors,
        );

        return new PdoConnection(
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
            ),
        );
    }

    /**
     * @param iterable<ChangeRecord> $records
     *
     * @return list<int>
     */
    private function seqsOf(iterable $records): array
    {
        $seqs = [];

        foreach ($records as $record) {
            $seqs[] = $record->seq;
        }

        return $seqs;
    }

    private function change(string $dn): PendingChange
    {
        return new PendingChange(
            changeType: ChangeType::Add,
            dn: new Dn($dn),
            entryUuid: self::UUID,
            authzId: AuthzId::anonymous(),
        );
    }
}
