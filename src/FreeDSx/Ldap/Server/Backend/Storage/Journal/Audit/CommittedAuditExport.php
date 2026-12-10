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

use FreeDSx\Ldap\Server\Backend\Storage\Capability\TransactionListener\TransactionListenerInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;

/**
 * Reads back and exports what one transaction journaled once it commits.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class CommittedAuditExport implements TransactionListenerInterface
{
    private ?int $throughSeq = null;

    /**
     * @param int $afterSeq the seq just before the first record the transaction journaled
     */
    public function __construct(
        private readonly ChangeJournalInterface $journal,
        private readonly AuditExporter $exporter,
        private readonly int $afterSeq,
    ) {}

    /**
     * The journal's last seq while the transaction still holds it is the last one the transaction committed.
     */
    public function beforeCommit(): void
    {
        $this->throughSeq = $this->journal->latestSeq();
    }

    public function afterCommit(): void
    {
        $this->exporter->exportRange(
            $this->journal,
            $this->afterSeq,
            $this->throughSeq ?? $this->afterSeq,
        );
    }

    public function afterRollback(): void {}
}
