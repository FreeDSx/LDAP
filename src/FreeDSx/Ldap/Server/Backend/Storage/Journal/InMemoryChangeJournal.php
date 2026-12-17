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

namespace FreeDSx\Ldap\Server\Backend\Storage\Journal;

use FreeDSx\Ldap\Server\Backend\Storage\Capability\TransactionListener\NoTransactionListeners;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\TransactionListener\TransactionListenerInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\TransactionListener\TransactionListenersInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeRecord;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Clock\SystemClock;
use FreeDSx\Ldap\Server\Utility\Uuid;

/**
 * Array-backed change journal for in-process runners that drops what a rolled-back storage transaction appended.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class InMemoryChangeJournal implements ChangeJournalInterface, TransactionListenerInterface
{
    /**
     * @var list<ChangeRecord>
     */
    private array $records = [];

    private int $seq = 0;

    /**
     * The seq before the open storage transaction first appended, or null when none is open.
     */
    private ?int $seqBeforeTransaction = null;

    private readonly string $generation;

    /**
     * The newest record pruned, kept so a consumer that read up to it can still be recognized.
     */
    private JournalPosition $floor;

    public function __construct(
        private readonly ReplicaId $origin = new ReplicaId(),
        private readonly ClockInterface $clock = new SystemClock(),
        private readonly TransactionListenersInterface $transactions = new NoTransactionListeners(),
    ) {
        $this->generation = Uuid::v4();
        $this->floor = JournalPosition::start();
    }

    public function append(PendingChange $change): ChangeRecord
    {
        $this->joinTransaction();

        $record = new ChangeRecord(
            seq: ++$this->seq,
            origin: $this->origin,
            createdAt: $this->clock->now(),
            change: $change,
            token: JournalPosition::newToken(),
        );
        $this->records[] = $record;

        return $record;
    }

    public function appendAll(array $changes): array
    {
        return array_map(
            $this->append(...),
            $changes,
        );
    }

    /**
     * @return list<ChangeRecord>
     */
    public function read(
        int $afterSeq = 0,
        ?int $throughSeq = null,
        int $limit = self::DEFAULT_READ_LIMIT,
    ): array {
        $from = $this->firstAfter($afterSeq);
        $to = $throughSeq === null
            ? count($this->records)
            : $this->firstAfter($throughSeq);

        return array_slice(
            $this->records,
            $from,
            max(
                0,
                min(
                    $limit,
                    $to - $from,
                ),
            ),
        );
    }

    public function latestSeq(): int
    {
        return $this->seq;
    }

    public function head(): JournalPosition
    {
        $last = $this->records[count($this->records) - 1] ?? null;

        return $last === null
            ? $this->floor
            : new JournalPosition(
                $last->seq,
                $last->token,
            );
    }

    public function recognizes(JournalPosition $position): bool
    {
        if ($position->seq === $this->floor->seq) {
            return $position->equals($this->floor);
        }
        $record = $this->records[$this->firstAfter($position->seq - 1)] ?? null;

        return $record !== null
            && $position->equals(new JournalPosition(
                $record->seq,
                $record->token,
            ));
    }

    public function retainsSince(int $afterSeq): bool
    {
        // Prune drops an oldest-first prefix, so the first retained record is the window floor. An
        // empty journal only serves a consumer already at the high-water mark.
        if ($this->records === []) {
            return $afterSeq >= $this->seq;
        }

        return $afterSeq + 1 >= $this->records[0]->seq;
    }

    public function origin(): ReplicaId
    {
        return $this->origin;
    }

    public function generation(): string
    {
        return $this->generation;
    }

    public function sharesAcrossProcesses(): bool
    {
        return false;
    }

    public function beforeCommit(): void {}

    public function afterCommit(): void
    {
        $this->seqBeforeTransaction = null;
    }

    public function afterRollback(): void
    {
        $seq = $this->seqBeforeTransaction ?? $this->seq;
        $this->records = array_slice(
            $this->records,
            0,
            $this->firstAfter($seq),
        );
        $this->seq = $seq;
        $this->seqBeforeTransaction = null;
    }

    public function prune(RetentionPolicy $policy): int
    {
        $removed = max(
            $this->overRecordCap($policy->maxRecords),
            $this->pastAgeWindow($policy->maxAgeSeconds),
        );

        if ($removed === 0) {
            return 0;
        }
        $newestRemoved = $this->records[$removed - 1];
        $this->floor = new JournalPosition(
            $newestRemoved->seq,
            $newestRemoved->token,
        );
        $this->records = array_slice(
            $this->records,
            $removed,
        );

        return $removed;
    }

    /**
     * @return int<0, max>
     */
    private function overRecordCap(?int $maxRecords): int
    {
        if ($maxRecords === null) {
            return 0;
        }

        return max(
            0,
            count($this->records) - $maxRecords,
        );
    }

    /**
     * Counts up to the first record inside the window, which removes only a prefix as the PDO journal does.
     *
     * @return int<0, max>
     */
    private function pastAgeWindow(?int $maxAgeSeconds): int
    {
        if ($maxAgeSeconds === null) {
            return 0;
        }
        $oldest = $this->clock->now()->getTimestamp() - $maxAgeSeconds;

        foreach ($this->records as $index => $record) {
            if ($record->createdAt->getTimestamp() >= $oldest) {
                return $index;
            }
        }

        return count($this->records);
    }

    private function joinTransaction(): void
    {
        if ($this->seqBeforeTransaction !== null) {
            return;
        }
        $joined = $this->transactions->listen(
            $this,
            $this,
        );

        if ($joined) {
            $this->seqBeforeTransaction = $this->seq;
        }
    }

    /**
     * The index of the first record past the seq, found by halving since records are kept in seq order.
     */
    private function firstAfter(int $seq): int
    {
        $low = 0;
        $high = count($this->records);

        while ($low < $high) {
            $mid = intdiv(
                $low + $high,
                2,
            );

            if ($this->records[$mid]->seq <= $seq) {
                $low = $mid + 1;

                continue;
            }

            $high = $mid;
        }

        return $low;
    }
}
