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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoJournalDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Statement\PooledStatement;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\ImmediateWriterQueue;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriterQueueInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeRecord;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Clock\EpochMicroseconds;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\BlockingSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\System\Clock\SystemClock;
use Generator;

/**
 * Change journal persisting records to the same database and transaction as the PDO storage.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class PdoChangeJournal implements ChangeJournalInterface
{
    /**
     * Records per insert. Ten placeholders each, inside the 999 bound SQLite builds before 3.32 compile in.
     */
    private const RECORDS_PER_STATEMENT = 90;

    /**
     * Records removed per transaction, to keep other clients from waiting.
     */
    private const RECORDS_PER_PRUNE = 2_000;

    private const PRUNE_PAUSE_SECONDS = 0.001;

    public function __construct(
        private PdoConnection $connection,
        private PdoJournalDialectInterface $dialect,
        private PdoJournalGeneration $generation,
        private ReplicaId $origin = new ReplicaId(),
        private ClockInterface $clock = new SystemClock(),
        private SleeperInterface $sleeper = new BlockingSleeper(),
        private WriterQueueInterface $writes = new ImmediateWriterQueue(),
    ) {}

    public function append(PendingChange $change): ChangeRecord
    {
        return $this->appendAll([$change])[0] ?? throw new RuntimeException('The journal record was not stamped.');
    }

    public function appendAll(array $changes): array
    {
        if ($changes === []) {
            return [];
        }
        $records = [];

        // Joins the write transaction that a journaled change already runs in, rather than nesting a savepoint in it.
        $this->connection->joinAtomic(function () use ($changes, &$records): void {
            $this->connection->execute(
                $this->dialect->queryJournalSeqBump(),
                [count($changes)],
            );
            $records = $this->stamped(
                $changes,
                $this->latestSeq() - count($changes),
            );

            foreach (array_chunk($records, self::RECORDS_PER_STATEMENT) as $chunk) {
                $this->connection->execute(
                    $this->dialect->queryJournalInsert(count($chunk)),
                    $this->insertParameters($chunk),
                );
            }
        });

        return $records;
    }

    public function read(
        int $afterSeq = 0,
        ?int $throughSeq = null,
        int $limit = self::DEFAULT_READ_LIMIT,
    ): iterable {
        return $this->streamRecords($this->connection->execute(
            $this->dialect->queryJournalReadRange(),
            [
                $afterSeq,
                $throughSeq ?? PHP_INT_MAX,
                $limit,
            ],
        ));
    }

    public function latestSeq(): int
    {
        return $this->connection
            ->execute($this->dialect->queryJournalSeqRead())
            ->fetchIntColumn() ?? 0;
    }

    public function head(): JournalPosition
    {
        $row = $this->connection
            ->execute($this->dialect->queryJournalHead())
            ->fetch();

        if (!is_array($row)) {
            return JournalPosition::start();
        }

        return new JournalPosition(
            $this->intColumn(
                $row,
                'seq',
            ),
            $this->stringColumn(
                $row,
                'token',
            ),
        );
    }

    public function recognizes(JournalPosition $position): bool
    {
        $token = $this->connection
            ->execute(
                $this->dialect->queryJournalTokenAt(),
                [
                    $position->seq,
                    $position->seq,
                ],
            )
            ->fetchStringColumn();

        return $token !== null
            && hash_equals(
                $token,
                $position->token,
            );
    }

    public function retainsSince(int $afterSeq): bool
    {
        $minSeq = $this->oldestSeq();

        // Empty journal: only a consumer already at the high-water mark is retained (mirrors InMemoryChangeJournal).
        if ($minSeq === null) {
            return $afterSeq >= $this->latestSeq();
        }

        return $afterSeq + 1 >= $minSeq;
    }

    public function prune(RetentionPolicy $policy): int
    {
        $keepFrom = max(
            $this->recordCapFloor($policy),
            $this->ageWindowFloor($policy),
        );
        $removed = 0;

        while (($oldest = $this->oldestSeq()) !== null && $oldest < $keepFrom) {
            $batchEnd = min(
                $keepFrom,
                $oldest + self::RECORDS_PER_PRUNE,
            );
            $removed += $this->writes->run(
                fn(): int => $this->connection->atomic(fn(): int => $this->deleteBelow($batchEnd)),
            );
            $this->sleeper->sleep(self::PRUNE_PAUSE_SECONDS);
        }

        return $removed;
    }

    public function origin(): ReplicaId
    {
        return $this->origin;
    }

    public function generation(): string
    {
        return $this->generation->value();
    }

    public function sharesAcrossProcesses(): bool
    {
        return true;
    }

    /**
     * Stamped under the sequence row lock that orders the seqs, each one past the last.
     *
     * @param list<PendingChange> $changes
     *
     * @return list<ChangeRecord>
     */
    private function stamped(
        array $changes,
        int $lastSeq,
    ): array {
        $createdAt = $this->clock->now();
        $records = [];

        foreach ($changes as $change) {
            $records[] = new ChangeRecord(
                seq: ++$lastSeq,
                origin: $this->origin,
                createdAt: $createdAt,
                change: $change,
                token: JournalPosition::newToken(),
            );
        }

        return $records;
    }

    /**
     * @param list<ChangeRecord> $records
     *
     * @return list<string|int|null>
     */
    private function insertParameters(array $records): array
    {
        $parameters = [];

        foreach ($records as $record) {
            $change = $record->change;

            array_push(
                $parameters,
                $record->seq,
                (string) $this->origin,
                EpochMicroseconds::fromDateTime($record->createdAt),
                $change->changeType->value,
                $change->dn->toString(),
                $change->entryUuid,
                $change->authzId->toString(),
                $change->previousDn?->toString(),
                $this->encodePreImage($change->preImage),
                $record->token,
            );
        }

        return $parameters;
    }

    private function oldestSeq(): ?int
    {
        return $this->connection
            ->execute($this->dialect->queryJournalMinSeq())
            ->fetchIntColumn();
    }

    private function recordCapFloor(RetentionPolicy $policy): int
    {
        if ($policy->maxRecords === null) {
            return 0;
        }

        // No seq is ever skipped, even by a change that was rolled back.
        return $this->latestSeq() - $policy->maxRecords + 1;
    }

    /**
     * Deletes by seq rather than by timestamp, so the age window can only ever remove a prefix.
     */
    private function ageWindowFloor(RetentionPolicy $policy): int
    {
        if ($policy->maxAgeSeconds === null) {
            return 0;
        }

        // Read ahead of the window to keep whatever is recorded in between.
        $afterLatest = $this->latestSeq() + 1;
        $cutoff = EpochMicroseconds::fromSeconds($this->clock->now()->getTimestamp() - $policy->maxAgeSeconds);

        return $this->connection
            ->execute(
                $this->dialect->queryJournalAgeKeepFloor(),
                [$cutoff],
            )
            ->fetchIntColumn() ?? $afterLatest;
    }

    /**
     * Keeps the newest record removed as the floor, where a consumer that read up to it is still recognized.
     */
    private function deleteBelow(int $keepFrom): int
    {
        $newest = $this->connection
            ->execute(
                $this->dialect->queryJournalNewestBelow(),
                [$keepFrom],
            )
            ->fetch();

        if (!is_array($newest)) {
            return 0;
        }

        $this->connection->execute(
            $this->dialect->queryJournalFloorUpdate(),
            [
                $this->intColumn(
                    $newest,
                    'seq',
                ),
                $this->stringColumn(
                    $newest,
                    'token',
                ),
            ],
        );

        return $this->connection
            ->execute(
                $this->dialect->queryJournalDeleteBelow(),
                [$keepFrom],
            )
            ->rowCount();
    }

    /**
     * @param array<array-key, mixed> $row
     */
    private function toRecord(array $row): ChangeRecord
    {
        $dn = new Dn($this->stringColumn($row, 'dn'));
        $previousDn = is_string($row['previous_dn'] ?? null)
            ? new Dn($this->stringColumn($row, 'previous_dn'))
            : null;

        return new ChangeRecord(
            seq: $this->intColumn($row, 'seq'),
            origin: new ReplicaId($this->stringColumn($row, 'origin')),
            createdAt: EpochMicroseconds::toDateTime($this->intColumn($row, 'created_at')),
            change: new PendingChange(
                changeType: ChangeType::from($this->stringColumn($row, 'change_type')),
                dn: $dn,
                entryUuid: $this->stringColumn($row, 'entry_uuid'),
                authzId: AuthzId::fromString($this->stringColumn($row, 'authz_id')),
                previousDn: $previousDn,
                preImage: $this->decodePreImage($row['pre_image'] ?? null, $dn),
            ),
            token: $this->stringColumn(
                $row,
                'token',
            ),
        );
    }

    /**
     * @param array<array-key, mixed> $row
     */
    private function stringColumn(
        array $row,
        string $key,
    ): string {
        $value = $row[$key] ?? null;

        return is_scalar($value)
            ? (string) $value
            : '';
    }

    /**
     * @param array<array-key, mixed> $row
     */
    private function intColumn(
        array $row,
        string $key,
    ): int {
        $value = $row[$key] ?? null;

        return is_numeric($value)
            ? (int) $value
            : 0;
    }

    private function encodePreImage(?Entry $preImage): ?string
    {
        if ($preImage === null) {
            return null;
        }

        return serialize($preImage->toArray());
    }

    private function decodePreImage(
        mixed $encoded,
        Dn $dn,
    ): ?Entry {
        if (!is_string($encoded)) {
            return null;
        }

        /** @var array<string, list<string>> $attributes */
        $attributes = unserialize(
            $encoded,
            ['allowed_classes' => false],
        );

        return Entry::fromArray(
            $dn->toString(),
            $attributes,
        );
    }

    /**
     * @return Generator<ChangeRecord>
     */
    private function streamRecords(PooledStatement $stmt): Generator
    {
        while (($row = $stmt->fetch()) !== false) {
            if (is_array($row)) {
                yield $this->toRecord($row);
            }
        }
    }
}
