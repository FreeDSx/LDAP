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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Journal\Read;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\JournalLapsedException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OperationSignalledException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeRecord;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\JournalPosition;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeReadGuardInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeScope;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeStream;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use PHPUnit\Framework\TestCase;

final class ChangeStreamTest extends TestCase
{
    private InMemoryChangeJournal $journal;

    private ChangeStream $subject;

    private ChangeStream $paged;

    protected function setUp(): void
    {
        $this->journal = new InMemoryChangeJournal();
        $this->subject = new ChangeStream($this->journal);
        $this->paged = new ChangeStream(
            $this->journal,
            pageSize: 2,
        );
    }

    public function test_since_reads_more_records_than_one_page_in_order(): void
    {
        $this->appendMany(5);

        $records = iterator_to_array($this->paged->since());

        self::assertSame(
            [1, 2, 3, 4, 5],
            array_map(
                static fn(ChangeRecord $record): int => $record->seq,
                $records,
            ),
        );
    }

    public function test_the_guard_is_checked_before_every_record_read_including_those_outside_the_scope(): void
    {
        $this->append('cn=a,dc=other,dc=com');
        $this->append('cn=b,dc=other,dc=com');
        $this->append('cn=c,dc=example,dc=com');
        $guard = $this->guardStoppingAfter(PHP_INT_MAX);

        iterator_to_array($this->paged->since(
            0,
            ChangeScope::wholeSubtree(new Dn('dc=example,dc=com')),
            null,
            $guard,
        ));

        self::assertSame(
            3,
            $guard->checks,
        );
    }

    public function test_a_guard_stops_a_read_across_a_run_of_records_outside_the_scope(): void
    {
        for ($i = 1; $i <= 5; $i++) {
            $this->append("cn=o{$i},dc=other,dc=com");
        }
        $this->append('cn=c,dc=example,dc=com');
        $guard = $this->guardStoppingAfter(2);

        try {
            iterator_to_array($this->paged->since(
                0,
                ChangeScope::wholeSubtree(new Dn('dc=example,dc=com')),
                null,
                $guard,
            ));
            self::fail('The guard did not stop the read.');
        } catch (OperationSignalledException) {
        }

        self::assertSame(
            3,
            $guard->checks,
        );
    }

    public function test_a_page_with_nothing_in_scope_does_not_end_the_stream(): void
    {
        $this->append('cn=a,dc=other,dc=com');
        $this->append('cn=b,dc=other,dc=com');
        $this->append('cn=c,dc=example,dc=com');

        self::assertSame(
            [3],
            array_map(
                static fn(ChangeRecord $record): int => $record->seq,
                iterator_to_array($this->paged->since(
                    0,
                    ChangeScope::wholeSubtree(new Dn('dc=example,dc=com')),
                )),
            ),
        );
    }

    public function test_since_stops_at_a_through_seq_on_a_page_boundary(): void
    {
        $this->appendMany(5);

        self::assertSame(
            [1, 2, 3, 4],
            array_map(
                static fn(ChangeRecord $record): int => $record->seq,
                iterator_to_array($this->paged->since(
                    0,
                    null,
                    4,
                )),
            ),
        );
    }

    public function test_a_record_pruned_before_it_is_read_ends_the_stream_as_lapsed(): void
    {
        $this->appendMany(5);

        $this->expectException(JournalLapsedException::class);

        foreach ($this->paged->since() as $record) {
            $this->journal->prune(new RetentionPolicy(maxRecords: 1));
        }
    }

    public function test_pruning_only_records_already_read_does_not_lapse(): void
    {
        $this->appendMany(4);
        $seqs = [];

        foreach ($this->paged->since() as $record) {
            $seqs[] = $record->seq;
            $this->journal->prune(new RetentionPolicy(maxRecords: 2));
        }

        self::assertSame(
            [1, 2, 3, 4],
            $seqs,
        );
    }

    public function test_since_from_a_position_already_pruned_ends_as_lapsed(): void
    {
        $this->appendMany(3);
        $this->journal->prune(new RetentionPolicy(maxRecords: 1));

        $this->expectException(JournalLapsedException::class);

        iterator_to_array($this->subject->since());
    }

    public function test_since_returns_only_records_after_the_given_seq(): void
    {
        $this->append('cn=a,dc=example,dc=com');
        $this->append('cn=b,dc=example,dc=com');
        $this->append('cn=c,dc=example,dc=com');

        $seqs = array_map(
            static fn(ChangeRecord $record): int => $record->seq,
            iterator_to_array($this->subject->since(1)),
        );

        self::assertSame(
            [2, 3],
            $seqs,
        );
    }

    public function test_since_stops_at_the_through_seq(): void
    {
        $this->append('cn=a,dc=example,dc=com');
        $this->append('cn=b,dc=example,dc=com');
        $this->append('cn=c,dc=example,dc=com');
        $this->append('cn=d,dc=example,dc=com');

        $seqs = array_map(
            static fn(ChangeRecord $record): int => $record->seq,
            iterator_to_array($this->subject->since(
                1,
                null,
                3,
            )),
        );

        self::assertSame(
            [2, 3],
            $seqs,
        );
    }

    public function test_since_applies_the_through_seq_alongside_a_scope(): void
    {
        $this->append('cn=a,dc=example,dc=com');
        $this->append('cn=b,dc=other,dc=com');
        $this->append('cn=c,dc=example,dc=com');

        $entryDNs = array_map(
            static fn(ChangeRecord $record): string => $record->change->dn->toString(),
            iterator_to_array($this->subject->since(
                0,
                ChangeScope::wholeSubtree(new Dn('dc=example,dc=com')),
                2,
            )),
        );

        self::assertSame(
            ['cn=a,dc=example,dc=com'],
            $entryDNs,
        );
    }

    public function test_since_without_a_scope_returns_every_record(): void
    {
        $this->append('cn=a,dc=example,dc=com');
        $this->append('cn=b,dc=other,dc=com');

        self::assertCount(
            2,
            iterator_to_array($this->subject->since()),
        );
    }

    public function test_since_with_a_scope_filters_by_dn(): void
    {
        $this->append('dc=example,dc=com');
        $this->append('cn=a,dc=example,dc=com');
        $this->append('cn=b,dc=other,dc=com');

        $entryDNs = array_map(
            static fn(ChangeRecord $record): string => $record->change->dn->toString(),
            iterator_to_array($this->subject->since(
                0,
                ChangeScope::wholeSubtree(new Dn('dc=example,dc=com')),
            )),
        );

        self::assertSame(
            ['dc=example,dc=com', 'cn=a,dc=example,dc=com'],
            $entryDNs,
        );
    }

    public function test_head_reflects_the_journal_high_water_mark(): void
    {
        self::assertSame(
            0,
            $this->subject->head()->seq,
        );

        $this->append('cn=a,dc=example,dc=com');
        $this->append('cn=b,dc=example,dc=com');

        self::assertSame(
            2,
            $this->subject->head()->seq,
        );
    }

    public function test_recognizes_a_position_the_journal_passed_through(): void
    {
        $this->append('cn=a,dc=example,dc=com');
        $passed = $this->subject->head();
        $this->append('cn=b,dc=example,dc=com');

        self::assertTrue($this->subject->recognizes($passed));
        self::assertFalse($this->subject->recognizes(new JournalPosition(
            $passed->seq,
            'another-token',
        )));
    }

    public function test_retains_since_reflects_the_journal_window(): void
    {
        $this->append('cn=a,dc=example,dc=com');
        $this->append('cn=b,dc=example,dc=com');

        self::assertTrue($this->subject->retainsSince(0));
    }

    /**
     * A move out of scope is only visible as a delete if the record survives scope filtering to be interpreted.
     */
    public function test_since_yields_a_move_whose_previous_dn_was_in_scope(): void
    {
        $this->appendMove(
            'cn=a,dc=other,dc=com',
            'cn=a,dc=example,dc=com',
        );

        self::assertCount(
            1,
            iterator_to_array($this->subject->since(
                0,
                ChangeScope::wholeSubtree(new Dn('dc=example,dc=com')),
            )),
        );
    }

    public function test_since_skips_a_move_that_touched_the_scope_at_neither_end(): void
    {
        $this->appendMove(
            'cn=a,dc=other,dc=com',
            'cn=a,dc=elsewhere,dc=com',
        );

        self::assertCount(
            0,
            iterator_to_array($this->subject->since(
                0,
                ChangeScope::wholeSubtree(new Dn('dc=example,dc=com')),
            )),
        );
    }

    /**
     * @return ChangeReadGuardInterface&object{checks: int}
     */
    private function guardStoppingAfter(int $records): ChangeReadGuardInterface
    {
        return new class ($records) implements ChangeReadGuardInterface {
            public int $checks = 0;

            public function __construct(private readonly int $stopsAfter) {}

            public function beforeRecord(): void
            {
                $this->checks++;

                if ($this->checks > $this->stopsAfter) {
                    throw new OperationSignalledException();
                }
            }
        };
    }

    private function appendMany(int $count): void
    {
        for ($i = 1; $i <= $count; $i++) {
            $this->append("cn=e{$i},dc=example,dc=com");
        }
    }

    private function append(string $dn): void
    {
        $this->journal->append(new PendingChange(
            changeType: ChangeType::Add,
            dn: new Dn($dn),
            entryUuid: '11111111-1111-4111-8111-111111111111',
            authzId: AuthzId::anonymous(),
        ));
    }

    private function appendMove(
        string $dn,
        string $previousDn,
    ): void {
        $this->journal->append(new PendingChange(
            changeType: ChangeType::ModRdn,
            dn: new Dn($dn),
            entryUuid: '11111111-1111-4111-8111-111111111111',
            authzId: AuthzId::anonymous(),
            previousDn: new Dn($previousDn),
        ));
    }
}
