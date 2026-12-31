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

namespace FreeDSx\Ldap\Protocol\ServerProtocolHandler\Generated;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\MetricsSnapshotException;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerProtocolHandlerInterface;
use FreeDSx\Ldap\Server\Metrics\MetricsSnapshotProvider;
use FreeDSx\Ldap\Server\Metrics\Snapshot\ReplicaMetrics;
use FreeDSx\Ldap\Server\Metrics\Snapshot\TaskMetrics;
use FreeDSx\Ldap\Server\GeneratedEntry;
use FreeDSx\Ldap\Server\ServerRunner\ConnectionCeiling;
use FreeDSx\Ldap\Server\System\Resources\ConnectionCapacity;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\ServerOptions;

use function array_filter;
use function array_merge;
use function gethostname;
use function gmdate;
use function max;
use function time;

/**
 * Serves the server-generated cn=monitor entry from the current metrics snapshot.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ServerMonitorHandler implements ServerProtocolHandlerInterface
{
    public const DN = GeneratedEntry::Monitor->value;

    public function __construct(
        private readonly ServerOptions $options,
        private readonly MetricsSnapshotProvider $snapshots,
        private readonly GeneratedEntryResponder $responder,
        private readonly ConnectionCapacity $capacity,
        private readonly ConnectionCeiling $ceiling,
    ) {}

    public function handleRequest(
        LdapMessageRequest $message,
        TokenInterface $token,
    ): ResponseStream {
        return $this->responder->respondWith(
            $message,
            Entry::fromArray(
                self::DN,
                $this->attributes(),
            ),
            $token,
        );
    }

    /**
     * @return array<string, list<string>>
     */
    private function attributes(): array
    {
        return array_filter(array_merge(
            $this->serverAttributes(),
            $this->metricAttributes(),
        ));
    }

    /**
     * What the server knows about itself, which stands whether any metrics can be read.
     *
     * @return array<string, list<string>>
     */
    private function serverAttributes(): array
    {
        return [
            'objectClass' => ['top', 'extensibleObject'],
            'cn' => ['monitor'],
            'serverHost' => $this->serverHost(),
            'serverVersion' => $this->optionalString($this->options->getDseVendorVersion()),
            'serverRunner' => [$this->options->getRunnerConfig()->getMode()->value],
            'connectionsMax' => [(string) $this->maxConnections()],
        ];
    }

    private function maxConnections(): int
    {
        return $this->ceiling->applyTo(
            $this->capacity->maxConnections($this->options->getNetworkConfig()),
        );
    }

    /**
     * Counters nobody could read are left out rather than published as zeroes.
     *
     * @return array<string, list<string>>
     */
    private function metricAttributes(): array
    {
        try {
            $snapshot = $this->snapshots->snapshot();
        } catch (MetricsSnapshotException) {
            return [];
        }

        $lifecycle = $snapshot->lifecycle;
        $connections = $snapshot->connections;
        $operations = $snapshot->operations;
        $traffic = $snapshot->traffic;
        $journal = $snapshot->journal;

        return [
            'serverStartTime' => $this->generalizedTime($lifecycle->startedAt),
            'serverUptimeSeconds' => $this->uptimeSeconds($lifecycle->startedAt),
            'serverWorkers' => $this->workers($lifecycle->workers),
            'configReloadCount' => [(string) $lifecycle->reloadCount],
            'configReloadTime' => $this->generalizedTime($lifecycle->lastReloadAt),
            'connectionsActive' => [(string) $connections->active],
            'connectionsTotal' => [(string) $connections->total],
            'connectionsRejected' => [(string) $connections->rejected],
            'connectionsWriteTimeouts' => [(string) $connections->writeTimeouts],
            'connectionsIdleTimeouts' => [(string) $connections->idleTimeouts],
            'connectionsReadTimeouts' => [(string) $connections->readTimeouts],
            'connectionsRequestSizeExceeded' => [(string) $connections->requestSizeExceeded],
            'connectionsProtocolErrors' => [(string) $connections->protocolErrors],
            'connectionsUnavailable' => [(string) $connections->unavailable],
            'journalPruneSuccesses' => [(string) $journal->pruneSuccesses],
            'journalPruneFailures' => [(string) $journal->pruneFailures],
            'operationsCompleted' => [(string) $operations->total()],
            'operationsFailed' => [(string) $operations->totalErrors()],
            'operationsByType' => $this->formatCounts($operations->counts),
            'operationsByResultCode' => $this->formatCounts($operations->resultCodeCounts),
            'bindsByMethod' => $this->formatCounts($operations->bindCounts),
            'searchesByScope' => $this->formatCounts($operations->searchScopeCounts),
            'operationsAvgLatencyMsByType' => $this->avgLatencyMsByType(
                $operations->counts,
                $operations->durationSeconds,
            ),
            'operationsInProgressByType' => $this->operationsInProgress($snapshot->operationsInProgress),
            'trafficBytesSent' => [(string) $traffic->bytesSent],
            'trafficBytesReceived' => [(string) $traffic->bytesReceived],
            'trafficEntriesReturned' => [(string) $traffic->entriesReturned],
        ] + $this->replicaAttributes(
            'replica',
            $snapshot->replica,
        ) + $this->replicaAttributes(
            'sharedSync',
            $snapshot->sharedSync,
        ) + $this->taskAttributes($snapshot->tasks);
    }

    /**
     * Each value names its task, and all are left out when no long-lived task runs.
     *
     * @param array<string, TaskMetrics> $tasks
     * @return array<string, list<string>>
     */
    private function taskAttributes(array $tasks): array
    {
        $states = [];
        $failures = [];
        $restarts = [];
        $lastFailures = [];

        foreach ($tasks as $name => $task) {
            $states[] = $name . '=' . $task->state->value;
            $failures[$name] = $task->failures;
            $restarts[$name] = $task->restarts;
            foreach ($this->generalizedTime($task->lastFailureAt) as $time) {
                $lastFailures[] = $name . '=' . $time;
            }
        }

        return [
            'taskStateByName' => $states,
            'taskFailuresByName' => $this->formatCounts($failures),
            'taskRestartsByName' => $this->formatCounts($restarts),
            'taskLastFailureTimeByName' => $lastFailures,
        ];
    }

    /**
     * Left out when the server is not a replica.
     *
     * @return array<string, list<string>>
     */
    private function replicaAttributes(
        string $prefix,
        ?ReplicaMetrics $replica,
    ): array {
        if ($replica === null) {
            return [];
        }

        return [
            $prefix . 'State' => [$replica->state->value],
            $prefix . 'LastSuccessTime' => $this->generalizedTime($replica->lastSuccessAt),
            $prefix . 'LastFailureTime' => $this->generalizedTime($replica->lastFailureAt),
            $prefix . 'ConsecutiveFailures' => [(string) $replica->consecutiveFailures],
        ];
    }

    /**
     * Omitted when the runner has no worker model.
     *
     * @return list<string>
     */
    private function workers(int $workers): array
    {
        if ($workers <= 0) {
            return [];
        }

        return [(string) $workers];
    }

    /**
     * The in-flight gauge is only meaningful where clients share a process.
     *
     * @param array<string, int> $inProgress
     * @return list<string>
     */
    private function operationsInProgress(array $inProgress): array
    {
        if (!$this->options->getRunnerConfig()->sharesProcess()) {
            return [];
        }

        return $this->formatCounts($inProgress);
    }

    /**
     * Mean latency per operation type in milliseconds, derived from the summed duration and count.
     *
     * @param array<string, int> $counts
     * @param array<string, float> $durationSeconds
     * @return list<string>
     */
    private function avgLatencyMsByType(
        array $counts,
        array $durationSeconds,
    ): array {
        $values = [];

        foreach ($counts as $operation => $count) {
            if ($count <= 0) {
                continue;
            }

            $averageMs = (($durationSeconds[$operation] ?? 0.0) / $count) * 1000;
            $values[] = $operation . '=' . (string) round(
                $averageMs,
                2,
            );
        }

        return $values;
    }

    /**
     * @return list<string>
     */
    private function serverHost(): array
    {
        $host = gethostname();

        if ($host === false) {
            return [];
        }

        return [$host];
    }

    /**
     * Render a count map as multivalue "key=count" strings.
     *
     * @param array<array-key, int> $counts
     * @return list<string>
     */
    private function formatCounts(array $counts): array
    {
        $values = [];

        foreach ($counts as $key => $count) {
            $values[] = $key . '=' . $count;
        }

        return $values;
    }

    /**
     * @return list<string>
     */
    private function generalizedTime(int $timestamp): array
    {
        if ($timestamp <= 0) {
            return [];
        }

        return [gmdate('YmdHis\\Z', $timestamp)];
    }

    /**
     * @return list<string>
     */
    private function uptimeSeconds(int $startedAt): array
    {
        if ($startedAt <= 0) {
            return [];
        }

        return [(string) max(
            0,
            time() - $startedAt,
        )];
    }

    /**
     * @return list<string>
     */
    private function optionalString(?string $value): array
    {
        if ($value === null) {
            return [];
        }

        return [$value];
    }
}
