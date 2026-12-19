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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter;

use DateTimeImmutable;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoRowLockDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\LockableTable;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Statement\PdoColumnCastTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Statement\PooledStatement;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\OperationalChanges;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\LocalStateSupersession;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\PrimaryPosition;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ReplicaForwardState;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ReplicaPasswordState;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ReplicaPasswordStateStoreInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use PDO;

use function is_array;
use function json_decode;
use function json_encode;
use function max;

/**
 * Replica-local password-policy state persisted as a JSON row per entryUUID.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class PdoReplicaPasswordStateStore implements ReplicaPasswordStateStoreInterface
{
    use PdoColumnCastTrait;

    private const TABLE = LockableTable::ReplicaPasswordState->value;

    private const POSITION_TABLE = LockableTable::ReplicaSyncPosition->value;

    private const POSITION_ID = 1;

    public function __construct(
        private PdoConnection $connection,
        private PdoRowLockDialectInterface $dialect,
        private LocalStateSupersession $supersession,
    ) {}

    public function load(string $uuid): ReplicaPasswordState
    {
        return $this->recordFor($uuid)->state ?? ReplicaPasswordState::empty();
    }

    /**
     * @param callable(ReplicaPasswordState): OperationalChanges $merge
     */
    public function atomicMutate(
        string $uuid,
        ?DateTimeImmutable $version,
        callable $merge,
    ): bool {
        return $this->connection->atomic(function () use ($uuid, $version, $merge): bool {
            $this->lockStateRow($uuid);

            $record = $this->recordFor($uuid);
            if ($record === null || $record->state->isNewerThan($version)) {
                return false;
            }

            // State recorded against another password no longer counts; the merge starts from empty.
            $base = $record->state->isRecordedAgainst($version)
                ? $record->state
                : ReplicaPasswordState::empty();
            $changes = $merge($base);

            if ($changes->isEmpty()) {
                return true;
            }

            $next = $base
                ->withChanges($changes)
                ->withVersion($version);

            if (!$record->state->equals($next)) {
                $this->upsert($record->applied($next));
            }

            return true;
        });
    }

    public function listUnforwarded(int $limit = 100): array
    {
        $table = self::TABLE;
        $statement = $this->connection->execute(
            <<<SQL
                SELECT s.entry_uuid, e.lc_dn, s.state, s.seq, s.forwarded_seq
                FROM $table s
                INNER JOIN entries e ON e.entry_uuid = s.entry_uuid
                WHERE s.seq > s.forwarded_seq
                ORDER BY s.seq ASC
                LIMIT ?
                SQL,
            [max(0, $limit)],
        );

        $pending = [];
        while (($row = $statement->fetch()) !== false) {
            if (!is_array($row)) {
                continue;
            }

            $pending[] = new ReplicaForwardState(
                $this->stringColumn($row['entry_uuid']),
                new Dn($this->stringColumn($row['lc_dn'])),
                $this->decode($this->stringColumn($row['state'])),
                $this->intColumn($row['seq']),
                $this->intColumn($row['forwarded_seq']),
            );
        }

        return $pending;
    }

    /**
     * The sync position is locked first, as recording it does, which keeps an acknowledgement and the sync from missing each other.
     */
    public function markForwarded(
        string $uuid,
        int $sequence,
        ?PrimaryPosition $acknowledged,
    ): void {
        $this->connection->atomic(function () use ($uuid, $sequence, $acknowledged): void {
            $synced = $this->lockSyncedPosition();

            $table = self::TABLE;
            $this->connection->execute(
                <<<SQL
                    UPDATE $table
                    SET forwarded_seq = ?, acked_origin = ?, acked_generation = ?, acked_seq = ?
                    WHERE entry_uuid = ? AND forwarded_seq < ? AND seq >= ?
                    SQL,
                [
                    $sequence,
                    $acknowledged?->origin,
                    $acknowledged?->generation,
                    $acknowledged?->seq,
                    $uuid,
                    $sequence,
                    $sequence,
                ],
            );

            if ($synced !== null) {
                $this->dropAcknowledgedThrough(
                    $synced,
                    [$uuid],
                );
            }
        });
    }

    public function recordSyncedThrough(PrimaryPosition $position): void
    {
        $this->connection->atomic(function () use ($position): void {
            $previous = $this->lockSyncedPosition();

            $positionTable = self::POSITION_TABLE;
            $this->connection->execute(
                <<<SQL
                    UPDATE $positionTable
                    SET origin = ?, generation = ?, seq = ?
                    WHERE id = ?
                    SQL,
                [
                    $position->origin,
                    $position->generation,
                    $position->seq,
                    self::POSITION_ID,
                ],
            );

            if ($previous === null || !$previous->isFromSameJournalAs($position)) {
                $this->reforwardAcknowledgedElsewhere($position);
            }

            $this->dropAcknowledgedThrough(
                $position,
                $this->acknowledgedThrough($position),
            );
        });
    }

    /**
     * The row lock plus re-load makes the supersession check atomic, so a failure from a racing bind is never dropped.
     */
    public function discardIfSuperseded(
        string $uuid,
        UserPasswordState $authoritative,
        PasswordLockoutRules $lockout = new PasswordLockoutRules(),
    ): void {
        $this->connection->atomic(function () use ($uuid, $authoritative, $lockout): void {
            $this->lockStateRow($uuid);

            $record = $this->recordFor($uuid);

            if ($record === null || $record->state->isEmpty()) {
                return;
            }

            $local = $record->state->toUserPasswordState($record->dn);

            if (!$this->supersession->isSuperseded($local, $authoritative, $lockout)) {
                return;
            }

            // The row stays, or a late acknowledgement could mark the next write as sent.
            $this->upsert($record->discarded());
        });
    }

    private function deleteRow(string $uuid): void
    {
        $table = self::TABLE;
        $this->connection->execute(
            <<<SQL
                DELETE FROM $table
                WHERE entry_uuid = ?
                SQL,
            [$uuid],
        );
    }

    private function lockSyncedPosition(): ?PrimaryPosition
    {
        $this->connection->usingPdo(fn(PDO $pdo): array => $this->dialect->lockRowForWrite(
            $pdo,
            LockableTable::ReplicaSyncPosition,
            [self::POSITION_ID],
        ));

        $positionTable = self::POSITION_TABLE;
        $row = $this->connection
            ->execute(
                <<<SQL
                    SELECT origin, generation, seq
                    FROM $positionTable
                    WHERE id = ?
                    SQL,
                [self::POSITION_ID],
            )
            ->fetch();

        return is_array($row)
            ? $this->positionIn($row)
            : null;
    }

    /**
     * Fully acknowledged rows the position covers, chosen without locks so that only the rows dropped get locked.
     *
     * @return list<string>
     */
    private function acknowledgedThrough(PrimaryPosition $position): array
    {
        $table = self::TABLE;

        return $this->uuidsOf($this->connection->execute(
            <<<SQL
                SELECT entry_uuid
                FROM $table
                WHERE acked_origin = ? AND acked_generation = ? AND acked_seq <= ? AND forwarded_seq = seq
                SQL,
            [
                $position->origin,
                $position->generation,
                $position->seq,
            ],
        ));
    }

    /**
     * Each row is checked again by key, as an acknowledgement may have changed it since it was chosen.
     *
     * @param list<string> $uuids
     */
    private function dropAcknowledgedThrough(
        PrimaryPosition $position,
        array $uuids,
    ): void {
        $table = self::TABLE;

        foreach ($uuids as $uuid) {
            $this->connection->execute(
                <<<SQL
                    DELETE FROM $table
                    WHERE entry_uuid = ? AND forwarded_seq = seq
                        AND acked_origin = ? AND acked_generation = ? AND acked_seq <= ?
                    SQL,
                [
                    $uuid,
                    $position->origin,
                    $position->generation,
                    $position->seq,
                ],
            );
        }
    }

    /**
     * State another journal acknowledged goes to this one again, as the primary now behind it never took it in.
     */
    private function reforwardAcknowledgedElsewhere(PrimaryPosition $position): void
    {
        $table = self::TABLE;
        $elsewhere = 'forwarded_seq = seq AND acked_seq IS NOT NULL AND (acked_origin <> ? OR acked_generation <> ?)';
        $candidates = $this->uuidsOf($this->connection->execute(
            <<<SQL
                SELECT entry_uuid
                FROM $table
                WHERE $elsewhere
                SQL,
            [
                $position->origin,
                $position->generation,
            ],
        ));

        foreach ($candidates as $uuid) {
            $this->connection->execute(
                <<<SQL
                    UPDATE $table
                    SET forwarded_seq = seq - 1, acked_origin = NULL, acked_generation = NULL, acked_seq = NULL
                    WHERE entry_uuid = ? AND $elsewhere
                    SQL,
                [
                    $uuid,
                    $position->origin,
                    $position->generation,
                ],
            );
        }
    }

    /**
     * @return list<string>
     */
    private function uuidsOf(PooledStatement $statement): array
    {
        $uuids = [];

        foreach ($statement->rows() as $row) {
            if (is_array($row)) {
                $uuids[] = $this->stringColumn($row['entry_uuid']);
            }
        }

        return $uuids;
    }

    private function recordFor(string $uuid): ?ReplicaForwardState
    {
        $table = self::TABLE;
        $row = $this->connection
            ->execute(
                <<<SQL
                    SELECT e.lc_dn, s.state, s.seq, s.forwarded_seq, s.acked_origin, s.acked_generation, s.acked_seq
                    FROM entries e
                    LEFT JOIN $table s ON s.entry_uuid = e.entry_uuid
                    WHERE e.entry_uuid = ?
                    SQL,
                [$uuid],
            )
            ->fetch();
        if (!is_array($row)) {
            return null;
        }

        $dn = new Dn($this->stringColumn($row['lc_dn']));
        if ($row['state'] === null) {
            return ReplicaForwardState::initial(
                $uuid,
                $dn,
            );
        }

        return new ReplicaForwardState(
            $uuid,
            $dn,
            $this->decode($this->stringColumn($row['state'])),
            $this->intColumn($row['seq']),
            $this->intColumn($row['forwarded_seq']),
            $this->positionIn(
                $row,
                'acked_',
            ),
        );
    }

    /**
     * The position held in a row's origin, generation and seq columns, or null when any of them is unset.
     *
     * @param array<mixed> $row
     */
    private function positionIn(
        array $row,
        string $prefix = '',
    ): ?PrimaryPosition {
        $origin = $row[$prefix . 'origin'] ?? null;
        $generation = $row[$prefix . 'generation'] ?? null;
        $seq = $row[$prefix . 'seq'] ?? null;
        if ($origin === null || $generation === null || $seq === null) {
            return null;
        }

        return new PrimaryPosition(
            $this->stringColumn($origin),
            $this->stringColumn($generation),
            $this->intColumn($seq),
        );
    }

    private function upsert(ReplicaForwardState $record): void
    {
        $this->deleteRow($record->uuid);
        $table = self::TABLE;
        $this->connection->execute(
            <<<SQL
                INSERT INTO $table (entry_uuid, state, seq, forwarded_seq, acked_origin, acked_generation, acked_seq)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                SQL,
            [
                $record->uuid,
                $this->encode($record->state),
                $record->sequence,
                $record->forwarded,
                $record->acknowledged?->origin,
                $record->acknowledged?->generation,
                $record->acknowledged?->seq,
            ],
        );
    }

    private function lockStateRow(string $uuid): void
    {
        $this->connection->usingPdo(fn(PDO $pdo): array => $this->dialect->lockRowForWrite(
            $pdo,
            LockableTable::ReplicaPasswordState,
            [$uuid],
        ));
    }

    private function encode(ReplicaPasswordState $state): string
    {
        $json = json_encode($state->toArray());
        if ($json === false) {
            throw new StorageIoException('Failed to encode replica password-policy state.');
        }

        return $json;
    }

    private function decode(string $state): ReplicaPasswordState
    {
        /** @var array<string, list<string>>|null $decoded */
        $decoded = json_decode(
            $state,
            true,
        );
        if (!is_array($decoded)) {
            throw new StorageIoException('Failed to decode replica password-policy state; storage row is corrupted.');
        }

        return ReplicaPasswordState::fromArray($decoded);
    }
}
