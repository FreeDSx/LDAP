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

namespace FreeDSx\Ldap\Server\Metrics\Snapshot;

/**
 * An immutable point-in-time view of the collected server metrics, grouped by area.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class MetricsSnapshot
{
    /**
     * @param array<string, int> $operationsInProgress In-flight count per operation type (a live gauge, not a counter).
     * @param ?ReplicaMetrics $replica The replica's sync of its directory data.
     * @param ?ReplicaMetrics $sharedSync The replica's sync of the shared configuration.
     * @param array<string, TaskMetrics> $tasks Each long-lived background task by name.
     */
    public function __construct(
        public LifecycleMetrics $lifecycle = new LifecycleMetrics(),
        public ConnectionMetrics $connections = new ConnectionMetrics(),
        public OperationMetrics $operations = new OperationMetrics(),
        public array $operationsInProgress = [],
        public TrafficMetrics $traffic = new TrafficMetrics(),
        public JournalMetrics $journal = new JournalMetrics(),
        public ?ReplicaMetrics $replica = null,
        public ?ReplicaMetrics $sharedSync = null,
        public array $tasks = [],
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'lifecycle' => $this->lifecycle->toArray(),
            'connections' => $this->connections->toArray(),
            'operations' => $this->operations->toArray(),
            'operations_in_progress' => $this->operationsInProgress,
            'traffic' => $this->traffic->toArray(),
            'journal' => $this->journal->toArray(),
            'replica' => $this->replica?->toArray(),
            'shared_sync' => $this->sharedSync?->toArray(),
            'tasks' => array_map(
                static fn(TaskMetrics $task): array => $task->toArray(),
                $this->tasks,
            ),
        ];
    }

    /**
     * @param array<array-key, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            lifecycle: LifecycleMetrics::fromArray(self::section(
                $data,
                'lifecycle',
            )),
            connections: ConnectionMetrics::fromArray(self::section(
                $data,
                'connections',
            )),
            operations: OperationMetrics::fromArray(self::section(
                $data,
                'operations',
            )),
            operationsInProgress: SnapshotValue::toIntMap($data['operations_in_progress'] ?? null),
            traffic: TrafficMetrics::fromArray(self::section(
                $data,
                'traffic',
            )),
            journal: JournalMetrics::fromArray(self::section(
                $data,
                'journal',
            )),
            replica: ReplicaMetrics::fromArray(self::section(
                $data,
                'replica',
            )),
            sharedSync: ReplicaMetrics::fromArray(self::section(
                $data,
                'shared_sync',
            )),
            tasks: self::tasks(self::section(
                $data,
                'tasks',
            )),
        );
    }

    /**
     * @param array<array-key, mixed> $data
     * @return array<string, TaskMetrics>
     */
    private static function tasks(array $data): array
    {
        $tasks = [];

        foreach ($data as $name => $task) {
            $metrics = is_array($task)
                ? TaskMetrics::fromArray($task)
                : null;

            if ($metrics !== null) {
                $tasks[(string) $name] = $metrics;
            }
        }

        return $tasks;
    }

    /**
     * @param array<array-key, mixed> $data
     * @return array<array-key, mixed>
     */
    private static function section(
        array $data,
        string $key,
    ): array {
        $section = $data[$key] ?? [];

        return is_array($section)
            ? $section
            : [];
    }
}
