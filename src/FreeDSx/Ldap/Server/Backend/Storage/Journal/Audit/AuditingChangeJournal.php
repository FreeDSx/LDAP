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

namespace FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit;

use FreeDSx\Ldap\Server\Backend\Storage\Capability\TransactionListener\NoTransactionListeners;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\TransactionListener\TransactionListenersInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeRecord;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\JournalPosition;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ReplicaId;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use FreeDSx\Ldap\Server\Logging\EventLogger;

/**
 * Decorates a journal to send each record to an audit sink once its transaction commits.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AuditingChangeJournal implements ChangeJournalInterface
{
    public function __construct(
        private ChangeJournalInterface $journal,
        private AuditExporter $exporter,
        private TransactionListenersInterface $transactions = new NoTransactionListeners(),
    ) {}

    /**
     * Decorates the journal only when the config carries a sink, so callers need no conditional of their own.
     */
    public static function wrap(
        ChangeJournalInterface $journal,
        ChangeJournalConfig $config,
        SecretRedaction $secrets,
        TransactionListenersInterface $transactions = new NoTransactionListeners(),
        EventLogger $events = new EventLogger(null),
    ): ChangeJournalInterface {
        return $config->auditSink === null
            ? $journal
            : new self(
                $journal,
                new AuditExporter(
                    $config->auditSink,
                    $secrets,
                    $events,
                ),
                $transactions,
            );
    }

    public function append(PendingChange $change): ChangeRecord
    {
        $record = $this->journal->append($change);
        $this->exportOnCommit([$record]);

        return $record;
    }

    public function appendAll(array $changes): array
    {
        $records = $this->journal->appendAll($changes);
        $this->exportOnCommit($records);

        return $records;
    }

    public function read(
        int $afterSeq = 0,
        ?int $throughSeq = null,
        int $limit = self::DEFAULT_READ_LIMIT,
    ): iterable {
        return $this->journal->read(
            $afterSeq,
            $throughSeq,
            $limit,
        );
    }

    public function latestSeq(): int
    {
        return $this->journal->latestSeq();
    }

    public function head(): JournalPosition
    {
        return $this->journal->head();
    }

    public function recognizes(JournalPosition $position): bool
    {
        return $this->journal->recognizes($position);
    }

    public function retainsSince(int $afterSeq): bool
    {
        return $this->journal->retainsSince($afterSeq);
    }

    public function prune(RetentionPolicy $policy): int
    {
        return $this->journal->prune($policy);
    }

    public function origin(): ReplicaId
    {
        return $this->journal->origin();
    }

    public function generation(): string
    {
        return $this->journal->generation();
    }

    public function sharesAcrossProcesses(): bool
    {
        return $this->journal->sharesAcrossProcesses();
    }

    /**
     * Records appended outside any transaction are already committed and are written at once.
     *
     * @param list<ChangeRecord> $records
     */
    private function exportOnCommit(array $records): void
    {
        if ($records === []) {
            return;
        }
        $listening = $this->transactions->listen(
            $this,
            new CommittedAuditExport(
                $this->journal,
                $this->exporter,
                $records[0]->seq - 1,
            ),
        );

        if (!$listening) {
            $this->exporter->export($records);
        }
    }
}
