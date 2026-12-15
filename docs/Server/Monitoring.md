# Server Monitoring

The server can report aggregate metrics two ways:

* **`cn=monitor`**: an in-band entry read over LDAP with a base-scope search. Good for a quick health check.
* **A metrics recorder**: an out-of-band sink (Prometheus, StatsD, logs) that receives every operation and connection
  event. Good for dashboards, and it keeps reporting when the server is too busy to answer a `cn=monitor` query.

Both are off by default.

* [Quick Start](#quick-start)
* [The cn=monitor Entry](#the-cnmonitor-entry)
* [Access Control](#access-control)
* [Runner Differences](#runner-differences)
* [Push Exporters](#push-exporters)

## Quick Start

```php
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\ServerOptions;

$server = new LdapServer(
    (new ServerOptions($databaseConfig))
        ->setMonitorEnabled(true),
);
```

Then read it (as the administrator; see [Access Control](#access-control)):

```php
$client->bind('cn=admin,dc=example,dc=com', 'secret');

$entry = $client->read('cn=monitor');
```

The monitor DN is the fixed, well-known `cn=monitor`. The server reserves the name whether or not the feature is on.

## The cn=monitor Entry

`objectClass: top, extensibleObject`. The attributes are user attributes, returned for `*`, and any value that cannot be
determined is left off rather than returned empty.

| Attribute | Meaning |
| --- | --- |
| `serverHost` | Host name, to tell instances apart behind a load balancer. |
| `serverVersion` | The configured DSE vendor version, if set. |
| `serverRunner` | The process model in use (`pcntl` or `swoole`). |
| `serverWorkers` | Workers accepting connections. Omitted when the runner has no worker model. |
| `serverStartTime`, `serverUptimeSeconds` | Start time and seconds since. |
| `configReloadCount`, `configReloadTime` | Reloads that were actually performed, and the last one's time. A SIGHUP with nothing to reload, or one whose reload fails, does not count. |
| `connectionsActive` | Currently-open connections. |
| `connectionsTotal` | Connections accepted since start. |
| `connectionsRejected` | Connections turned away at the connection limit. |
| `connectionsWriteTimeouts`, `connectionsIdleTimeouts`, `connectionsReadTimeouts` | Connections closed by the write, idle or request read timeout. |
| `connectionsRequestSizeExceeded` | Connections dropped because a request exceeded `setMaxRequestSize`, `setMaxAnonymousRequestSize`, `setMaxRequestElements` or `setMaxHeldRequestSize`. |
| `connectionsProtocolErrors` | Connections dropped by a malformed/undecodable request PDU (Notice of Disconnection). |
| `connectionsUnavailable` | Connections dropped because the connection the session depended on was lost (Notice of Disconnection). On a proxy this counts sessions ended with their upstream. |
| `journalPruneSuccesses`, `journalPruneFailures` | Change-journal retention sweeps that completed or threw. |
| `connectionsMax` | The configured connection limit (`0` is unlimited). |
| `operationsCompleted`, `operationsFailed` | Total operations and the failed subset. |
| `operationsByType` | Per-type counts, e.g. `search=1402, bind=210, add=8`. |
| `operationsByResultCode` | Per-result-code counts, e.g. `0=1610, 49=3, 32=5`. |
| `operationsAvgLatencyMsByType` | Mean latency in milliseconds per type, e.g. `search=1.83, bind=0.42`. |
| `bindsByMethod` | Bind counts split by method, e.g. `anonymous=12, simple=200, sasl=8`. |
| `searchesByScope` | Search counts split by scope, e.g. `base=4, one=10, sub=1388`. |
| `operationsInProgressByType` | Operations currently executing, per type. Coroutine runner only (see [Runner Differences](#runner-differences)). |
| `trafficBytesSent`, `trafficBytesReceived` | LDAP protocol bytes written to and read from clients. |
| `trafficEntriesReturned` | Search-result entries returned to clients. |
| `replicaState` | Where a replica's sync with its provider stands: `connecting`, `refreshing`, `persisting`, `retrying` or `stopped`. This and the three below appear only on a [replica](Replication.md#read-only-replica). |
| `replicaLastSuccessTime` | The last time the sync made progress. |
| `replicaLastFailureTime` | The last time the sync failed. |
| `replicaConsecutiveFailures` | Failures since the sync last made progress. |
| `sharedSyncState`, `sharedSyncLastSuccessTime`, `sharedSyncLastFailureTime`, `sharedSyncConsecutiveFailures` | The same, for the replica's sync of the [shared configuration](Replication.md#shared-configuration). |
| `taskStateByName` | Each long-lived background task's state, e.g. `replica-sync=running`: `running`, `failed` (awaiting restart) or `stopped`. Shown, with the three below, only when such a task runs, as on a replica. |
| `taskFailuresByName` | How often each task failed: it threw, was killed, returned before shutdown, or could not be started. |
| `taskRestartsByName` | How often each task was started again after a failure. |
| `taskLastFailureTimeByName` | When each task last failed, for those that have. |

Apart from the consecutive failures, counters are monotonic since start and never reset; sample and diff them to get
rates. A restart starts them over.

## Access Control

By default only the configured administrator can read `cn=monitor`, and nobody can when no administrator is configured.
Open it to others with `withMonitorAccess()`, as shown in
[Server-Generated Entries](Access-Control.md#server-generated-entries).

## Runner Differences

**Swoole** (single process):

* `cn=monitor` is fully live.
* `operationsInProgressByType` is reported.
* When the worker running the replica restarts, `replicaState` shows `stopped` until it syncs again and
  `replicaConsecutiveFailures` starts over; the times are kept. `taskStateByName` likewise shows that worker's tasks
  as `stopped` until the new worker starts them, and their failure counts are kept.

**PCNTL** (forks per connection):

* Connection gauges are authoritative.
* Operation counts, traffic totals, and breakdowns are best-effort and current to within about one accept cycle.
* `operationsInProgressByType` is omitted: it is a per-child gauge the parent serving `cn=monitor` cannot aggregate.
* The replica reports its state from its own process. If that process dies after it starts syncing, `replicaState`
  shows `stopped` and `taskStateByName` shows its task as `failed` until the runner starts it again.
* Monitor data is published to a JSON file, by default a uniquely named file the parent creates in the system temp directory for each run; set `setMonitorSnapshotPath()` to relocate it.

For per-operation aggregation that survives saturation or spans instances, prefer a push exporter.

## Push Exporters

Provide any `MetricsRecorderInterface` to receive events out-of-band:

```php
$options->setMetricsRecorder($myRecorder);
```

Its one method, `record()`, receives each observation. Match on the type to pick out the ones you track and ignore the
rest, as new kinds may be added. All are in `FreeDSx\Ldap\Server\Metrics\Observation` except `ReplicaMetrics`, which is
in `FreeDSx\Ldap\Server\Metrics\Snapshot`:

| Observation | Received for |
| --- | --- |
| `OperationStartedObservation` | An operation entering its handler. |
| `OperationObservation` | An operation completing, with its result code and duration. |
| `TrafficObservation` | Protocol bytes sent and received, and search entries returned. |
| `ConnectionObservation` | An enum case for a connection opening, closing, being rejected, or closed by a limit or error. |
| `JournalObservation` | An enum case for a change-journal retention sweep succeeding or failing. |
| `ReplicaMetrics` | A change in a replica's sync state, with `session` naming the data or shared configuration sync. |
| `ServerObservation` | The server starting or reloading its configuration. |
| `TaskObservation` | A long-lived background task starting, failing or stopping, with its new `TaskState`, and `isRestart` set on a start after a failure. |

```php
use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Observation\MetricObservationInterface;
use FreeDSx\Ldap\Server\Metrics\Observation\OperationObservation;

final class StatsdRecorder implements MetricsRecorderInterface
{
    public function record(MetricObservationInterface $observation): void
    {
        if ($observation instanceof OperationObservation) {
            // Send $observation->operation, $observation->durationSeconds, ... to your client.
        }
    }
}
```

The recorder and `cn=monitor` are independent, so the two options compose:

| `setMonitorEnabled` | `setMetricsRecorder` | Result |
| --- | --- | --- |
| off | none | No-op, no overhead. |
| off | your recorder | Push only. No `cn=monitor` entry; your sink receives every event. |
| on | none | `cn=monitor` only. |
| on | your recorder | Both the in-band entry and out-of-band push. |

Prometheus is pull-based, but under PCNTL each process records its own events and a forked worker cannot host a scrape
endpoint, so push each process's events to a Pushgateway or StatsD. Under the single-process Swoole runner a pull-based
`/metrics` endpoint works. No Prometheus or StatsD adapters are bundled; implement the interface against your client.

A PCNTL connection process ends without running object destructors. A recorder or logger you supply that buffers events
should send each one as it happens or flush from a shutdown function.

When running the PCNTL runner, prefer `opcache.jit=off`; see the JIT note in [General Usage](General-Usage.md).
