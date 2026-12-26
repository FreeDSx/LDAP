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
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeRecord;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\JournalPosition;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ReplicaId;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class InMemoryChangeJournalTest extends TestCase
{
    private InMemoryChangeJournal $subject;

    private FrozenClock $clock;

    private InMemoryStorage $storage;

    protected function setUp(): void
    {
        $this->clock = FrozenClock::fromString('2025-05-15T12:00:00');
        $this->storage = EntryFixture::inMemoryStorage();
        $this->subject = new InMemoryChangeJournal(
            new ReplicaId('node-a'),
            $this->clock,
            $this->storage,
        );
    }

    public function test_a_rolled_back_storage_transaction_leaves_nothing_it_appended(): void
    {
        $this->subject->append($this->change('cn=a,dc=example,dc=com'));

        try {
            $this->storage->atomic(function (): void {
                $this->subject->append($this->change('cn=b,dc=example,dc=com'));
                $this->subject->append($this->change('cn=c,dc=example,dc=com'));

                throw new RuntimeException('application failure');
            });
        } catch (RuntimeException) {
        }
        $next = $this->subject->append($this->change('cn=d,dc=example,dc=com'));

        self::assertSame(
            [1, 2],
            $this->seqsOf($this->subject->read()),
        );
        self::assertSame(
            'cn=d,dc=example,dc=com',
            $next->change->dn->toString(),
        );
    }

    public function test_a_rollback_after_a_committed_transaction_drops_only_its_own_records(): void
    {
        $this->storage->atomic(function (): void {
            $this->subject->append($this->change('cn=a,dc=example,dc=com'));
        });

        try {
            $this->storage->atomic(function (): void {
                $this->subject->append($this->change('cn=b,dc=example,dc=com'));

                throw new RuntimeException('application failure');
            });
        } catch (RuntimeException) {
        }

        self::assertSame(
            [1],
            $this->seqsOf($this->subject->read()),
        );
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

    public function test_it_stamps_the_record_with_origin_clock_and_change(): void
    {
        $change = $this->change('cn=a,dc=example,dc=com');

        $record = $this->subject->append($change);

        self::assertSame(
            $change,
            $record->change,
        );
        self::assertTrue($record->origin->equals(new ReplicaId('node-a')));
        self::assertEquals(
            $this->clock->now(),
            $record->createdAt,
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

    public function test_read_after_a_pruned_prefix_starts_at_the_first_record_past_the_seq(): void
    {
        foreach (['a', 'b', 'c', 'd'] as $cn) {
            $this->subject->append($this->change("cn={$cn},dc=example,dc=com"));
        }
        $this->subject->prune(new RetentionPolicy(maxRecords: 2));

        self::assertSame(
            [3, 4],
            $this->seqsOf($this->subject->read(1)),
        );
        self::assertSame(
            [4],
            $this->seqsOf($this->subject->read(3)),
        );
    }

    public function test_read_without_an_argument_returns_everything(): void
    {
        $this->subject->append($this->change('cn=a,dc=example,dc=com'));
        $this->subject->append($this->change('cn=b,dc=example,dc=com'));

        self::assertCount(
            2,
            iterator_to_array($this->subject->read()),
        );
    }

    public function test_an_unbounded_policy_prunes_nothing(): void
    {
        $this->subject->append($this->change('cn=a,dc=example,dc=com'));
        $this->subject->append($this->change('cn=b,dc=example,dc=com'));

        self::assertSame(
            0,
            $this->subject->prune(new RetentionPolicy()),
        );
        self::assertCount(
            2,
            iterator_to_array($this->subject->read()),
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

    public function test_pruning_leaves_the_seq_counter_climbing(): void
    {
        $this->subject->append($this->change('cn=a,dc=example,dc=com'));
        $this->subject->append($this->change('cn=b,dc=example,dc=com'));
        $this->subject->append($this->change('cn=c,dc=example,dc=com'));

        $this->subject->prune(new RetentionPolicy(maxRecords: 1));

        self::assertSame(
            3,
            $this->subject->latestSeq(),
        );
        self::assertSame(
            4,
            $this->subject->append($this->change('cn=d,dc=example,dc=com'))->seq,
        );
    }

    public function test_it_retains_from_any_seq_when_nothing_has_been_pruned(): void
    {
        $this->subject->append($this->change('cn=a,dc=example,dc=com'));
        $this->subject->append($this->change('cn=b,dc=example,dc=com'));

        self::assertTrue($this->subject->retainsSince(0));
        self::assertTrue($this->subject->retainsSince(1));
    }

    public function test_a_cookie_at_the_pruned_floor_is_still_retained(): void
    {
        for ($i = 0; $i < 5; $i++) {
            $this->subject->append($this->change("cn={$i},dc=example,dc=com"));
        }
        $this->subject->prune(new RetentionPolicy(maxRecords: 2));

        // Pruned seq 1-3, retained 4-5: a consumer last at seq 3 still gets every record it needs.
        self::assertTrue($this->subject->retainsSince(3));
    }

    public function test_a_cookie_below_the_pruned_floor_has_lapsed(): void
    {
        for ($i = 0; $i < 5; $i++) {
            $this->subject->append($this->change("cn={$i},dc=example,dc=com"));
        }
        $this->subject->prune(new RetentionPolicy(maxRecords: 2));

        // A consumer last at seq 2 needs seq 3, which was pruned.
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

    public function test_the_age_window_keeps_a_record_a_lower_seq_outlived(): void
    {
        $this->subject->append($this->change('cn=a,dc=example,dc=com'));
        $this->clock->setTo($this->clock->now()->modify('+10 seconds'));
        $this->subject->append($this->change('cn=late-stamp,dc=example,dc=com'));
        $this->clock->setTo($this->clock->now()->modify('-10 seconds'));
        $this->subject->append($this->change('cn=older-than-its-predecessor,dc=example,dc=com'));
        $this->clock->setTo($this->clock->now()->modify('+10 seconds'));
        $this->subject->append($this->change('cn=b,dc=example,dc=com'));

        $this->subject->prune(new RetentionPolicy(maxAgeSeconds: 5));

        self::assertSame(
            [2, 3, 4],
            $this->seqsOf($this->subject->read()),
        );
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

    public function test_a_rolled_back_append_leaves_the_head_where_it_was(): void
    {
        $this->subject->append($this->change('cn=a,dc=example,dc=com'));
        $head = $this->subject->head();

        try {
            $this->storage->atomic(function (): void {
                $this->subject->append($this->change('cn=b,dc=example,dc=com'));

                throw new RuntimeException('rollback');
            });
        } catch (RuntimeException) {
        }

        self::assertEquals(
            $head,
            $this->subject->head(),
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
            entryUuid: '11111111-1111-4111-8111-111111111111',
            authzId: AuthzId::anonymous(),
        );
    }
}
