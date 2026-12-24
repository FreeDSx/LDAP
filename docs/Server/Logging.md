Server Logging
================

* [Overview](#overview)
* [Wiring a Logger](#wiring-a-logger)
* [Event Catalog](#event-catalog)
* [Event Context Shape](#event-context-shape)
* [Tuning the Event Policy](#tuning-the-event-policy)
    * [Audit-Trail Events](#audit-trail-events)
    * [Exception Traces](#exception-traces)
    * [Custom Policies](#custom-policies)

## Overview

The server emits structured events through a configured PSR-3 logger. Each event has a stable name (e.g.
`ldap.bind.success`, `ldap.entry.modified`, `storage.journal.pruned`), carried in the context under `event`, a readable
log message describing what happened, and a context array with predictable keys.

Names are grouped by what they are about:

* `ldap.*`: LDAP protocol semantics, such as binds, writes, access control and the password policy.
* `storage.*`: storage maintenance, such as seeding and journal retention.
* `server.*`: the server process and its client connections.

Without a configured logger, the server runs silently.

## Wiring a Logger

Any PSR-3 `LoggerInterface` works — set it on `ServerOptions`:

```php
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\ServerOptions;

$server = new LdapServer((new ServerOptions($databaseConfig))->setLogger($logger));
```

## Event Catalog

Each event's log message is defined next to its case in `ServerEvent`; the tables say when it fires.

### LDAP Events

| Event                                 | Default | Level   | Fires when                                                |
|---------------------------------------|---------|---------|-----------------------------------------------------------|
| `ldap.bind.success`                   | on      | info    | Simple or SASL bind authenticates a user                  |
| `ldap.bind.failure`                   | on      | notice  | Bind authentication fails                                 |
| `ldap.bind.anonymous`                 | on      | info    | An anonymous bind is performed                            |
| `ldap.starttls.succeeded`             | on      | info    | TLS is negotiated on the connection                       |
| `ldap.starttls.failed`                | on      | notice  | StartTLS rejected (no cert / already encrypted)           |
| `ldap.network.confidentiality_unsatisfiable` | on | warning | No connection can satisfy the required confidentiality |
| `ldap.network.replication_confidentiality_unsatisfiable` | on | warning | A provider requires TLS for replication but no listener offers it |
| `ldap.starttls.buffer_discarded`      | on      | warning | Plaintext was pipelined behind a StartTLS request and dropped unread |
| `ldap.password_modify.success`        | on      | info    | Password modify completes                                 |
| `ldap.password_modify.failed`         | on      | notice  | Password modify rejected by ACL or constraint             |
| `ldap.password.hash_over_limits`      | on      | warning | A stored hash over the hash limits was not verified       |
| `ldap.password.cleartext_storage`     | on      | warning | At startup, the configured scheme stores passwords as cleartext |
| `ldap.password.credential_hash_below_floor` | on | warning | At startup, the configured scheme hashes below the manager and node minimum |
| `ldap.network.cleartext_binds`        | on      | warning | At startup and on each reload, credential binds are accepted in the clear |
| `ldap.authz.denied.write`             | on      | notice  | ACL denies an Add / Modify / Delete / ModifyDn / Compare  |
| `ldap.authz.denied.read`              | on      | notice  | ACL denies a Search or Paging request                     |
| `ldap.authz.denied.proxy`             | on      | notice  | A Proxied Authorization control is refused                |
| `ldap.authz.denied.control`           | on      | notice  | ACL denies a privileged control, naming it and the entry it was checked against, with what became of the request in `reason` |
| `ldap.control.critical.rejected`      | on      | notice  | Client sent a critical control the server doesn't support or won't apply |
| `ldap.schema.violation`               | on      | notice  | Add/Modify violates the schema (rejected, or allowed under Lenient mode / the Relax control) |
| `ldap.session.disconnect_notice`      | on      | notice  | Server sends an unsolicited Notice of Disconnect          |
| `ldap.session.ended`                  | on      | notice  | A session was ended because the account it bound as was deleted or can no longer bind |
| `ldap.session.identity_moved`         | on      | info    | A session followed the account it bound as to the DN its entry was renamed or moved to |
| `ldap.paging.session_evicted`         | on      | notice  | A connection hit `setMaxPagingSessions`, so its least recently started paged search was discarded |
| `ldap.sync.entry_skipped`             | on      | warning | An entry was left out of a content synchronization: by a provider for an unusable entryUUID, or by a replica for a DN not encoded as UTF-8 |
| `ldap.sync.history_diverged`          | on      | warning | A provider sent a sync consumer a full refresh because the consumer had read changes the provider no longer has, such as after a restore from a copy of its database |
| `ldap.subtree.deleted`                | on      | info    | A subtree delete removed entries, carrying how many and whether it completed |
| `ldap.password_policy.bind_refused`   | on      | notice  | A bind was refused by its account's state, whatever its password, with that state in `reason` |
| `ldap.password_policy.account_locked` | on      | warning | Failed binds, on this server or forwarded by a replica, locked an account out, once the lockout was stored, with the cause in `reason` |
| `ldap.password_policy.account_unlocked` | on    | info    | A bind, the state a replica forwarded, or a client's write removed an account's lockout, once that was stored, with the cause in `reason` |
| `ldap.password_policy.account_disabled` | on    | notice  | A client's Modify disabled an account, once that was stored |
| `ldap.password_policy.account_enabled` | on     | info    | A client's Modify enabled an account, once that was stored |
| `ldap.password_policy.expired`        | on      | notice  | A bind was refused because the password expired           |
| `ldap.password_policy.must_change`    | on      | info    | A bind succeeded with a reset password that must be changed first |
| `ldap.password_policy.grace_login`    | on      | info    | A bind used one of an expired password's grace logins     |
| `ldap.password_policy.change_rejected` | on     | notice  | A password change violated the password policy            |
| `ldap.password_policy.state_not_recorded` | on  | warning | A bind's password policy state could not be written to its entry, naming the entry and the refusal |
| `ldap.password_policy.unreadable`     | on      | warning | A bind was refused because the entry's password policy is not a usable `pwdPolicy` entry, naming the entry, the policy and why |
| `ldap.password_policy.history_unreadable` | on  | warning | A password change or removal dropped `pwdHistory` values that could not be decoded, once the change was stored, naming the entry and the attribute |
| `ldap.operation.refused`              | off     | notice  | A request was refused before it was processed             |
| `ldap.message.decode_failed`          | off     | notice  | A request could not be decoded and was answered with an error |
| `ldap.entry.added`                    | off     | info    | Add succeeds (audit-trail)                                |
| `ldap.entry.modified`                 | off     | info    | Modify succeeds (audit-trail)                             |
| `ldap.entry.deleted`                  | off     | info    | Delete succeeds (audit-trail)                             |
| `ldap.entry.renamed`                  | off     | info    | ModifyDn succeeds (audit-trail)                           |
| `ldap.search.authorized`              | off     | info    | Search/Paging completes after authorization (audit-trail) |
| `ldap.compare.completed`              | off     | info    | Compare completes (audit-trail)                           |

### Storage Events

| Event                          | Default | Level   | Fires when                                                |
|--------------------------------|---------|---------|-----------------------------------------------------------|
| `storage.import.entry_skipped` | on      | info    | While seeding with `setSkipExisting()`, an entry already at that DN was left untouched |
| `storage.import.completed`     | on      | info    | Seeding committed, carrying the entries added and skipped |
| `storage.import.failed`        | on      | warning | Seeding was rolled back, carrying how far it got          |
| `storage.journal.pruned`       | on      | info    | Journal retention removed records                         |
| `storage.journal.prune_failed` | on      | warning | Journal retention failed                                  |
| `storage.journal.audit_failed` | on      | error   | A committed change could not be written to the audit sink |

### Server Events

| Event                                | Default | Level   | Fires when                                                |
|--------------------------------------|---------|---------|-----------------------------------------------------------|
| `server.started`                     | on      | info    | The server is listening and accepting clients             |
| `server.start_refused`               | on      | error   | The configuration was refused; the cause names why        |
| `server.accept_failed`               | on      | error   | Accepting failed; retried unless the error was unexpected |
| `server.accept_recovered`            | on      | info    | Accepting connections works again                         |
| `server.shutdown.started`            | on      | info    | A shutdown signal was received, or a pool worker started after the pool began stopping |
| `server.shutdown.draining`           | on      | info    | The server stopped accepting and is waiting on open connections |
| `server.shutdown.forced`             | on      | warning | Connections still open past the shutdown timeout were closed |
| `server.shutdown.completed`          | on      | info    | The server has stopped                                    |
| `server.process.restart_delayed`     | on      | warning | A process serving clients waited before restarting, after ending within 10 s of starting |
| `server.client.connected`            | on      | info    | A client connected                                        |
| `server.client.rejected`             | on      | warning | A client was turned away, because the connection limit was reached, the server is shutting down, or it could not be started |
| `server.client.tls_failed`           | on      | warning | TLS could not be negotiated with an LDAPS client          |
| `server.client.error`                | on      | error   | An unhandled error ended a client connection              |
| `server.client.notify_failed`        | on      | warning | Telling a client that the server is going away failed     |
| `server.client.closed`               | on      | info    | A client connection closed                                |
| `server.client.reload_followed`      | on      | info    | An open client connection applied a reloaded configuration (PCNTL; under Swoole, open connections follow their worker's reload) |
| `server.client.write_timeout`        | on      | notice  | A client stopped reading and its connection was closed    |
| `server.client.idle_timeout`         | on      | notice  | A client was idle past the idle timeout and its connection was closed |
| `server.client.read_timeout`         | on      | notice  | A request took too long to arrive and its connection was closed |
| `server.reload.applied`              | on      | info    | A reload signal replaced the configuration                |
| `server.reload.failed`               | on      | error   | A reload failed and the current configuration was kept    |
| `server.reload.ignored`              | on      | info    | A reload signal arrived with nothing configured to reload |
| `server.reload.not_adopted`          | on      | error   | A server process could not adopt the reloaded configuration and serves no clients until a reload succeeds |
| `server.metrics.snapshot_failed`     | on      | warning | Publishing the cn=monitor snapshot started failing (PCNTL) |
| `server.metrics.snapshot_recovered`  | on      | info    | Publishing the cn=monitor snapshot works again (PCNTL)    |
| `server.metrics.channel_unavailable` | on      | info    | A forked process (a client connection or a background task) could not report its metrics to cn=monitor (PCNTL) |
| `server.task.failed`                 | on      | error   | A background task, such as journal retention, threw an error or could not be started; or a long-lived one, such as the replica sync daemon, was killed or ended before shutdown |
| `server.task.started`                | on      | info    | A long-lived background task, such as the replica sync daemon, started |
| `server.task.restarted`              | on      | warning | A long-lived background task restarted after a failure |
| `server.task.stopped`                | on      | info    | A long-lived background task stopped at shutdown |
| `server.replica.sync_started`        | on      | info    | A replica's sync daemon started                           |
| `server.replica.sync_stopped`        | on      | info    | A replica's sync daemon stopped                           |
| `server.replica.sync_failed`         | on      | warning | A replica's sync attempt failed; it is retried, after a backoff unless it is reloading the content |
| `server.replica.sync_halted`         | on      | error   | A replica stopped syncing until a restart: its primary sent an entry it cannot hold |
| `server.replica.idle_reconnect`      | on      | info    | A persisting replica heard nothing from its primary for the idle timeout and is reconnecting; not counted as a failure |
| `server.replica.forward_failed`      | on      | warning | A replica could not forward password policy state to its primary; it is retried after a backoff |
| `server.replica.credentials_refused` | on      | warning | The primary refused every password a replica has; its node may be disabled or need [its password set](Replication.md#rotating-a-replicas-password) |
| `server.replica.password_rotated`    | on      | info    | A replica changed its own password on its primary         |
| `server.replica.rotation_failed`     | on      | warning | A replica asked to change its own password could not, or got no answer; it is tried again after five minutes while still asked |
| `server.socket.unusable`             | on      | error   | A file already at the unix socket path could not be removed, so the server did not start |
| `server.concurrency_limited`         | on      | warning | At startup, the configuration limits how many clients the server can serve at once, with the cause in `reason` |
| `server.config.overridden`           | on      | warning | At startup, settings stored in the directory differ from the configured options and are served instead; the entry is in `dn` |
| `server.config.not_adopted`          | on      | warning | A replica could not adopt a section of the shared configuration, the section in `dn` and why in `reason` |
| `server.config.node_taken_over`      | on      | warning | At startup, a provider took over a read-only node registered under its id and dropped that node's password; the entry is in `dn` |
| `server.config.node_refused`         | on      | notice  | A node's bind was refused or its session ended, the entry in `dn` and why in `reason` |
| `server.config.credential_policy_refused` | on      | notice  | A read-only node's [credential policy](Replication.md#credential-policy) refused an account, the account in `dn` and why in `reason` |
| `server.config.credential_policy_refuses_everyone` | on      | warning | At startup and on each reload, a read-only node's administrators include every account and its [credential policy](Replication.md#credential-policy) refuses them all |

Events marked PCNTL or Swoole only come from that runner.

The audit-trail events are opt-in because they fire on every successful write or read; enable them when full auditing is
needed, otherwise the default set covers security-relevant events without an overwhelming amount of noise.

## Event Context Shape

Every event carries a structured `context` array with a stable shape:

| Key                                                        | Source                                                             | Notes                                                                                              |
|------------------------------------------------------------|--------------------------------------------------------------------|----------------------------------------------------------------------------------------------------|
| `event`                                                    | always                                                             | The event's name, for filtering. The log message is a readable sentence describing it.             |
| `message_id`                                               | per-request events                                                 | LDAP message ID — correlates server log lines with the client's view.                              |
| `control_oids`                                             | per-request events                                                 | List of the control OIDs the request was processed with (empty list when none). A control denial lists the control denied. |
| `subject`                                                  | events with a bound identity                                       | Sub-array with `username` and (if authenticated) `dn`. Omitted for events with no acting identity. |
| `target`                                                   | events that act on an entry                                        | Sub-array; shape varies (see below).                                                               |
| `operation`                                                | write / compare events                                             | One of `add`, `modify`, `delete`, `modify_dn`, `compare`.                                          |
| `result_code`                                              | failure events                                                     | LDAP result code from the caught `OperationException`.                                             |
| `reason`                                                   | failure events, `ldap.starttls.buffer_discarded`                   | Human-readable diagnostic. Taken from the exception on failure events.                             |
| `reason`                                                   | `server.client.rejected`, `server.reload.ignored`, `server.reload.not_adopted`, `server.socket.unusable`, `server.task.failed` | `connection_limit`, `shutting_down` or `not_started` for a rejection; `no_reloader` or `unsupported` for an ignored reload; `restarted` or `applied_elsewhere` for a reload not adopted; `not_writeable` or `not_removable` for a socket; `error`, `not_started`, `killed` or `exited` for a task. |
| `reason`                                                   | `server.concurrency_limited`                                       | What limits concurrency; see [Concurrency Limits](Configuration.md#concurrency-limits).            |
| `reason`                                                   | `server.shutdown.started`                                          | `pool_stopping` for a pool worker that started after the pool began stopping, in place of a `signal`. |
| `reason`                                                   | `ldap.password_policy.bind_refused`                                | `disabled`, `locked_out`, `not_yet_valid`, `no_longer_valid` or `idle`. When several apply, the first in that order. |
| `reason`                                                   | `ldap.authz.denied.control`                                        | `ignored` when the control was not critical and the request went ahead without it, or `refused` when it was critical and the request was answered `unavailableCriticalExtension`. |
| `reason`                                                   | `ldap.password_policy.account_locked`, `ldap.password_policy.account_unlocked` | `failures` for a lockout. For an unlock, `expired` when the lockout had lapsed, `success` when a successful bind, here or on a replica, ended one still in force, `administrative` when a client's Modify removed it, or `password_change` when a password change did. |
| `task`                                                     | `server.task.*` events                                             | The background task's name.                                                                        |
| `signal`, `exit_code`                                      | `server.task.failed`                                               | The signal that killed the task's process, or the code it exited with when known (PCNTL).          |
| `seq`, `reason`                                            | `storage.journal.audit_failed`                                     | The journal seq of the change not written, or of the first one not written when reading them failed. `reason` is `not_retained` when retention removed the change before it was written. |
| `seq`                                                      | `ldap.sync.history_diverged`                                       | The journal seq the consumer's cookie said it had read up to.                                      |
| `primary`                                                  | `server.replica.*` events                                          | The primary the replica syncs from: each configured server with its port, or the socket path for a unix socket. |
| `base_dn`                                                  | `server.replica.*` events                                          | `cn=shared` on events of the replica's sync of the shared configuration; absent on those of its data sync. |
| `reason`, `dns`                                            | `server.replica.sync_failed`                                       | `error` when the attempt threw, with the exception context, or `unplaced_entries` when replicated entries could not be placed and the content is reloaded, with their DNs in `dns`. |
| `state`, `consecutive_failures`                            | `server.replica.sync_failed`                                       | The state the sync failed in (`connecting`, `refreshing` or `persisting`), and the failures since it last made progress, this one included. |
| `reason`, `dn`, `state`                                    | `server.replica.sync_halted`                                       | `outside_naming_context` for an entry outside every naming context the replica declares, `server_owned_context` for one within a context the server owns such as `cn=config`, `cross_context_move` for one moved from one of its naming contexts into another, `outside_shared_configuration` for one outside `cn=shared` sent to the sync of the shared configuration, or `not_a_node` when the provider refuses that sync to an identity it lets sync but that is not a registered node (`dn` is then `cn=shared`); with the entry's DN in `dn` and the state the sync halted in. |
| `backoff_seconds`                                          | `server.replica.sync_failed`, `server.replica.forward_failed`      | How long the daemon waits before trying again.                                                     |
| `reason`                                                   | `server.replica.rotation_failed`                                   | `bind_not_rotatable` when the replica does not bind by a password it can change, `upstream_unprotected` when its connection is not encrypted and verified, or `error` when the attempt threw, with the exception context. |
| `consecutive_failures`, `backoff_seconds`                  | `server.process.restart_delayed`                                   | How many processes in a row ended soon after starting, and how long this one waited: 0.5 s at first, doubling up to 30 s. |
| `restarts`, `consecutive_failures`, `backoff_seconds`      | `server.task.restarted`                                            | Restarts by this process, failures in a row within 60 s of starting, and the wait: 0.5 s doubling to 30 s, none after a longer run. |
| `dn`                                                       | `server.config.overridden`, `server.config.not_adopted`, `server.config.node_taken_over`, `server.config.node_refused` | The stored settings entry whose settings are served in place of the configured options, the section not adopted, or the node. |
| `reason`                                                   | `server.config.not_adopted`                                        | `missing` when the replica holds no copy of the section, or `invalid` when it holds a value the replica does not accept, with the exception context. |
| `reason`                                                   | `server.config.node_refused`                                       | `removed` when no node is registered at the entry, `changed` when a session's node was registered again or its password changed, `below_floor` when a password stored for it hashes below this server's [minimum hash costs](Configuration.md#passwordconfigsethashlimits), `disabled`, `not_yet_valid` or `no_longer_valid` for the state of its own entry, `on_replica` when this server is a replica, or `unprotected` when it bound over a connection that [replication confidentiality](Configuration.md#setrequireconfidentiality-1) refuses. |
| `dn`, `reason`                                             | `ldap.session.ended`                                               | The DN the session was bound as, and why: `deleted` when no entry holds the entryUUID it bound as, `replaced` when an entry was stored at a DN that held none at the bind, `disabled`, `not_yet_valid` or `no_longer_valid` for the account's own state, `moved` when the manager's entry moved away from its DN, `unverified` when the entry could not be read at the bind, or `not_authorized` when the grant to act as another identity no longer covers it. A session acting as another identity ends for the account it authenticated as as well. |
| `dn`, `target`                                             | `ldap.session.identity_moved`                                      | The DN the session was bound as, and the DN it now acts as.                                         |
| `dn`, `reason`, `attribute`                                | `server.config.credential_policy_refused`                          | The refused account, and why: `denied_group`, `denied_subtree` or `not_allowed` by the policy; `administrator` for an administrator; `reserved_context` for an entry under `cn=config` or `cn=shared`; `account_not_local` when the node holds no entry for it; `unresolved_deny` or `unusable_policy` when a policy value cannot be used; `own_node_missing` or `policy_unreadable` when the node cannot read its own entry; `administrators_undecided` or `undecided` when a check failed. `attribute` names the policy attribute, when one applies. |
| `socket`, `requested_workers`                              | `server.socket.unusable`, `server.concurrency_limited`             | The unix socket path, and the worker count that was configured.                                    |
| `worker_id`, `child_pid`, `signal`                         | `server.*` events                                                  | The Swoole worker, the PCNTL client process, and the signal that caused the event.                 |
| `max_connections`, `active_connections`                    | `server.client.rejected`, `server.shutdown.forced`                 | The connection limit reached, and the connections force closed.                                    |
| `open_file_limit`, `descriptors_per_client`                | `server.concurrency_limited`                                       | The open-file limit, and the open files each client holds.                                         |
| `memory_limit`, `max_held_request_size`, `max_request_size` | `server.concurrency_limited`                                      | The memory limit, what requests may hold at once, and the largest request allowed, in bytes.       |
| `recommended_memory_limit`                                 | `server.concurrency_limited`                                       | The least memory limit a server process needs, in bytes.                                           |
| `server_memory_limit`, `requested_memory_limit`            | `server.concurrency_limited`                                       | The memory set for the whole server, and the share of it a process asked PHP for, in bytes.        |
| `sqlite_heap_limit`, `connection_minimum`                  | `server.concurrency_limited`                                       | The SQLite heap limit, and the least one connection needs, in bytes.                               |
| `failures`                                                 | `server.accept_recovered`                                          | Accepts that failed before it recovered.                                                           |
| `validation_mode`                                          | `ldap.schema.violation`                                            | How it was handled: `strict` (rejected), `lenient` (allowed by policy), or `relaxed` (Relax control). |
| `mechanism`, `version`                                     | bind events                                                        | SASL mechanism name (or `simple`) and LDAP protocol version.                                       |
| `entries_added`, `entries_skipped`                         | `storage.import.completed`, `storage.import.failed`                | Counts for the batch. On a failure they say how far it got before the rollback.                    |
| `match`, `attribute`                                       | compare events                                                     | Match outcome + attribute compared.                                                                |
| `entries_returned`                                         | search events                                                      | Count of entries delivered to the client.                                                          |
| `base_dn`, `scope`                                         | search events                                                      | Inside `target`.                                                                                   |
| `new_rdn`, `new_superior_dn`                               | `ldap.entry.renamed`                                               | Inside `target`.                                                                                   |
| `policy_dn`                                                | `ldap.password_policy.unreadable`                                  | Inside `target`. The password policy entry that could not be used.                                 |
| `pid`, `conn_id`, `remote_ip`                              | connection scope                                                   | Auto-merged into every event from the runner's `ConnectionContext`. `remote_ip` is left out for a unix socket. |
| `reason_code`, `reason_message`                            | `ldap.session.disconnect_notice`                                   | The Notice of Disconnect's wire-level reason.                                                      |
| `exception_class`, `exception_message`, `exception_origin` | events caused by an exception, e.g. `ldap.session.disconnect_notice` triggered by an unexpected `Throwable` | FQCN, message, `file:line` of the throw site.                                                      |
| `exception_trace`                                          | as above, only when policy opts in                                 | Full `getTraceAsString()`. Disabled by default; see [Exception Traces](#exception-traces).         |

`subject.dn` is the acting identity. `target.dn` is the entry being acted on.

Example: a successful paged search produces a record like (audit-trail event opt-in):

```json
{
  "event": "ldap.search.authorized",
  "message_id": 1,
  "pid": 5642,
  "entries_returned": 50,
  "subject": { "username": "cn=alice,dc=example,dc=com", "dn": "cn=alice,dc=example,dc=com" },
  "target":  { "base_dn": "ou=people,dc=example,dc=com", "scope": 2 },
  "control_oids": ["1.2.840.113556.1.4.319"]
}
```

## Tuning the Event Policy

`EventLogPolicy` is an immutable value object passed via `ServerOptions::setEventLogPolicy()`. The default policy is
what the table above documents.

### Audit-Trail Events

Enable the per-operation success events as a group:

```php
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;

$options = (new ServerOptions($databaseConfig))
    ->setEventLogPolicy(EventLogPolicy::default()->withAuditTrail());
```

`withAuditTrail()` enables the following on top of the default set:

* `ldap.entry.added`
* `ldap.entry.modified`
* `ldap.entry.deleted`
* `ldap.entry.renamed`
* `ldap.search.authorized`
* `ldap.compare.completed`

### Exception Traces

By default, events caused by an exception (such as `ldap.session.disconnect_notice` triggered by an unexpected
`Throwable`) carry only:

* `exception_class`
* `exception_message`
* `exception_origin`

Enough to identify what threw and where. To include the full stack trace:

```php
$options = (new ServerOptions($databaseConfig))
    ->setEventLogPolicy(EventLogPolicy::default()->withExceptionTraces());
```

The trace is added under `exception_trace` only when this flag is set.

### Custom Policies

Compose policies fluently:

```php
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;

$policy = EventLogPolicy::default()
    ->withAuditTrail()
    ->withExceptionTraces()
    ->disable(ServerEvent::CompareCompleted)
    ->enable(ServerEvent::EntryDeleted);
```

Other factories:

- `EventLogPolicy::none()` : every event disabled.
- `EventLogPolicy::all()`  : every event enabled.
