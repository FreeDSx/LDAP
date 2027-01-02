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

use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeRecord;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use Throwable;

/**
 * Writes committed change records to the audit sink and records an event for any it cannot write.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class AuditExporter
{
    private const NOT_RETAINED = 'not_retained';

    public function __construct(
        private AuditSinkInterface $sink,
        private SecretRedaction $secrets,
        private EventLogger $events = new EventLogger(null),
    ) {}

    /**
     * @param iterable<ChangeRecord> $records
     */
    public function export(iterable $records): void
    {
        foreach ($records as $record) {
            $this->write($record);
        }
    }

    /**
     * Writes the records the journal holds past one seq through another, in pages.
     *
     * Note: The seqs of a committed range have no gaps. One the journal no longer holds is recorded as not retained.
     */
    public function exportRange(
        ChangeJournalInterface $journal,
        int $afterSeq,
        int $throughSeq,
    ): void {
        try {
            while ($afterSeq < $throughSeq) {
                $pageStart = $afterSeq;
                $records = $journal->read(
                    $pageStart,
                    $throughSeq,
                );

                foreach ($records as $record) {
                    if ($record->seq > $afterSeq + 1) {
                        $this->notRetained($afterSeq + 1);
                    }
                    $this->write($record);
                    $afterSeq = $record->seq;
                }

                if ($afterSeq === $pageStart) {
                    $this->notRetained($afterSeq + 1);

                    return;
                }
            }
        } catch (Throwable $e) {
            $this->failed(
                $afterSeq + 1,
                cause: $e,
            );
        }
    }

    private function write(ChangeRecord $record): void
    {
        try {
            $this->sink->write($this->secrets->apply($record));
        } catch (Throwable $e) {
            $this->failed(
                $record->seq,
                cause: $e,
            );
        }
    }

    private function notRetained(int $seq): void
    {
        $this->failed(
            $seq,
            [EventContext::REASON => self::NOT_RETAINED],
        );
    }

    /**
     * @param array<string, mixed> $context
     */
    private function failed(
        int $seq,
        array $context = [],
        ?Throwable $cause = null,
    ): void {
        try {
            $this->events->record(
                ServerEvent::AuditWriteFailed,
                [EventContext::SEQ => $seq] + $context,
                cause: $cause,
            );
        } catch (Throwable) {
            // A committed write must not fail because the logger did.
        }
    }
}
