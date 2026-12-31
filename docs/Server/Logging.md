Server Logging
================

* [Overview](#overview)
* [Wiring a Logger](#wiring-a-logger)
* [Event Catalog](#event-catalog)
    * [Authentication and Sessions](#authentication-and-sessions)
    * [Passwords and Account State](#passwords-and-account-state)
    * [Access Control and Refused Requests](#access-control-and-refused-requests)
    * [Directory Operations](#directory-operations)
    * [Configuration Warnings](#configuration-warnings)
    * [Server Lifecycle and Reload](#server-lifecycle-and-reload)
    * [Client Connections](#client-connections)
    * [Background Tasks and Metrics](#background-tasks-and-metrics)
    * [Seeding and Journal](#seeding-and-journal)
    * [Replication and Nodes](#replication-and-nodes)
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

Each event's log message is defined next to its case in `ServerEvent`; the tables say when it fires. The context keys
listed under an area are specific to its events; [Event Context Shape](#event-context-shape) covers the shared ones.

Every event is on by default unless marked *off by default*. Events marked PCNTL or Swoole only come from that runner.

### Authentication and Sessions

| Event                            | Level   | Fires when                                                |
|----------------------------------|---------|-----------------------------------------------------------|
| `ldap.bind.success`              | info    | Simple or SASL bind authenticates a user                  |
| `ldap.bind.failure`              | notice  | Bind authentication fails                                 |
| `ldap.bind.anonymous`            | info    | An anonymous bind is performed                            |
| `ldap.bind.certificate_refused`  | notice  | A client certificate cannot be mapped to one entry, or that entry refuses it |
| `ldap.starttls.succeeded`        | info    | TLS is negotiated on the connection                       |
| `ldap.starttls.failed`           | notice  | StartTLS rejected (no cert / already encrypted)           |
| `ldap.starttls.buffer_discarded` | warning | Plaintext was pipelined behind a StartTLS request and dropped unread |
| `ldap.session.disconnect_notice` | notice  | Server sends an unsolicited Notice of Disconnect          |
| `ldap.session.ended`             | notice  | A session was ended because the account it bound as was deleted or can no longer bind |
| `ldap.session.identity_moved`    | info    | A session followed the account it bound as to the DN its entry was renamed or moved to |

| Event                            | Key                             | Notes                                                     |
|----------------------------------|---------------------------------|-----------------------------------------------------------|
| `ldap.bind.success`, `ldap.bind.failure`, `ldap.bind.anonymous` | `mechanism`, `version` | SASL mechanism name (or `simple`), absent on an anonymous bind, and LDAP protocol version. |
| `ldap.bind.certificate_refused`  | `dn`, `reason`, `fingerprint`   | The fingerprint of the certificate, and why: `no_fingerprint` when the entry holds none and needs one, `other_fingerprint` when it only holds others, `no_match` or `several_matches` when the stored mapping finds no single entry, `unusable_attribute` when it names an attribute that cannot be searched, or `unreadable_name` when a name in the certificate cannot be read. The entry is only given for the first two. |
| `ldap.starttls.buffer_discarded` | `reason`                        | Human-readable diagnostic.                                |
| `ldap.session.disconnect_notice` | `reason_code`, `reason_message` | The Notice of Disconnect's wire-level reason.             |
| `ldap.session.ended`             | `dn`, `reason`                  | The DN the session was bound as, and why: `deleted` when no entry holds the entryUUID it bound as, `replaced` when an entry was stored at a DN that held none at the bind, `disabled`, `not_yet_valid` or `no_longer_valid` for the account's own state, `moved` when the manager's entry moved away from its DN, `unverified` when the entry could not be read at the bind, or `not_authorized` when the grant to act as another identity no longer covers it. A session acting as another identity ends for the account it authenticated as as well. |
| `ldap.session.identity_moved`    | `dn`, `target`                  | The DN the session was bound as, and the DN it now acts as. |

### Passwords and Account State

| Event                                     | Level   | Fires when                                                |
|-------------------------------------------|---------|-----------------------------------------------------------|
| `ldap.password_modify.success`            | info    | A Password Modify, or a Modify of `userPassword`, completes. `operation` tells which |
| `ldap.password_modify.failed`             | notice  | A Password Modify is rejected, other than by ACL          |
| `ldap.password.hash_over_limits`          | warning | A stored hash over the hash limits was not verified       |
| `ldap.password_policy.bind_refused`       | notice  | A bind was refused by the state of its account or password, with that state in `reason` |
| `ldap.password_policy.account_locked`     | warning | Failed binds, on this server or forwarded by a replica, locked an account out, once the lockout was stored, with the cause in `reason` |
| `ldap.password_policy.account_unlocked`   | info    | A bind, the state a replica forwarded, or a client's write removed an account's lockout, once that was stored, with the cause in `reason` |
| `ldap.password_policy.account_disabled`   | notice  | A client's Modify disabled an account, once that was stored |
| `ldap.password_policy.account_enabled`    | info    | A client's Modify enabled an account, once that was stored |
| `ldap.password_policy.must_change`        | info    | A bind succeeded with a reset password that must be changed first |
| `ldap.password_policy.grace_login`        | info    | A bind used one of an expired password's grace logins     |
| `ldap.password_policy.change_rejected`    | notice  | A password change violated the password policy            |
| `ldap.password_policy.state_not_recorded` | warning | A bind's password policy state could not be written to its entry, naming the entry and the refusal |
| `ldap.password_policy.unreadable`         | warning | A password policy is not a usable `pwdPolicy` entry, naming the policy and why. Logged for each bind refused under it, naming the entry too, and at startup for the default policy |
| `ldap.password_policy.history_unreadable` | warning | A password change or removal dropped `pwdHistory` values that could not be decoded, once the change was stored, naming the entry and the attribute |

| Event                                   | Key         | Notes                                                     |
|-----------------------------------------|-------------|-----------------------------------------------------------|
| `ldap.password_policy.bind_refused`     | `reason`    | `disabled`, `locked_out`, `not_yet_valid`, `no_longer_valid` or `idle` for the account, whatever its password. When several apply, the first in that order. `expired` for a correct password that has expired. |
| `ldap.password_policy.account_locked`   | `reason`    | `failures`.                                               |
| `ldap.password_policy.account_unlocked` | `reason`    | `expired` when the lockout had lapsed, `success` when a successful bind, here or on a replica, ended one still in force, `administrative` when a client's Modify removed it, or `password_change` when a password change did. |
| `ldap.password_policy.unreadable`       | `policy_dn` | Inside `target`. The password policy entry that could not be used. |

### Access Control and Refused Requests

| Event                            | Level  | Fires when                                                |
|----------------------------------|--------|-----------------------------------------------------------|
| `ldap.authz.denied.write`        | notice | ACL denies an Add / Modify / Delete / ModifyDn / Password Modify |
| `ldap.authz.denied.read`         | notice | ACL denies a Search, Paging or Compare request            |
| `ldap.authz.denied.proxy`        | notice | A Proxied Authorization control is refused                |
| `ldap.authz.denied.control`      | notice | ACL denies a privileged control, naming it and the entry it was checked against, with what became of the request in `reason` |
| `ldap.control.critical.rejected` | notice | Client sent a critical control the server doesn't support or won't apply |
| `server.config.access_rule_changed` | info | A [stored access rule](Configuration.md#stored-access-rules) was added, changed, or deleted |
| `server.config.limit_rule_changed` | info | A [stored search limit rule](Configuration.md#stored-search-limit-rules) was added, changed, or deleted |
| `ldap.schema.violation`          | notice | Add/Modify violates the schema (rejected, or allowed under Lenient mode / the Relax control) |
| `ldap.paging.session_evicted`    | notice | A connection hit [maxPagingSessions](Configuration.md#maxpagingsessions), so its least recently started paged search was discarded |
| `ldap.operation.refused`         | notice | A request was refused before it was processed (*off by default*) |
| `ldap.operation.failed`          | error  | A request failed because of the server itself, with the cause in `reason` |
| `ldap.message.decode_failed`     | notice | A request could not be decoded and was answered with an error (*off by default*) |

| Event                       | Key               | Notes                                                     |
|-----------------------------|-------------------|-----------------------------------------------------------|
| `ldap.authz.denied.control` | `reason`          | `ignored` when the control was not critical and the request went ahead without it, or `refused` when it was critical and the request was answered `unavailableCriticalExtension`. |
| `ldap.schema.violation`     | `validation_mode` | How it was handled: `strict` (rejected), `lenient` (allowed by policy), or `relaxed` (Relax control). |
| `ldap.operation.failed`     | `reason`          | `storage_unavailable` when the database could not be reached, `storage_exhausted` when it ran out of resources, or `unexpected_error` for any other error in the server. |

### Directory Operations

All but `ldap.subtree.deleted` are audit-trail events. They are *off by default* because they fire on every successful
write or read; [enable them](#audit-trail-events) when full auditing is needed.

| Event                    | Level | Fires when                                                |
|--------------------------|-------|-----------------------------------------------------------|
| `ldap.entry.added`       | info  | Add succeeds (*off by default*)                           |
| `ldap.entry.modified`    | info  | Modify succeeds (*off by default*)                        |
| `ldap.entry.deleted`     | info  | Delete succeeds (*off by default*)                        |
| `ldap.entry.renamed`     | info  | ModifyDn succeeds (*off by default*)                      |
| `ldap.search.authorized` | info  | Search/Paging completes after authorization (*off by default*) |
| `ldap.compare.completed` | info  | Compare completes (*off by default*)                      |
| `ldap.subtree.deleted`   | info  | A subtree delete removed entries, carrying how many and whether it completed |

| Event                    | Key                          | Notes                                                     |
|--------------------------|------------------------------|-----------------------------------------------------------|
| `ldap.entry.renamed`     | `new_rdn`, `new_superior_dn` | Inside `target`.                                          |
| `ldap.search.authorized` | `entries_returned`           | Count of entries delivered to the client.                 |
| `ldap.search.authorized` | `base_dn`, `scope`           | Inside `target`.                                          |
| `ldap.compare.completed` | `match`, `attribute`         | Match outcome + attribute compared, the latter inside `target`. |

### Configuration Warnings

| Event                               | Level   | Fires when                                                |
|-------------------------------------|---------|-----------------------------------------------------------|
| `ldap.password.cleartext_storage`   | warning | At startup, the configured scheme stores passwords as cleartext |
| `ldap.network.cleartext_binds`      | warning | At startup and on each reload, credential binds are accepted in the clear |
| `server.config.refuses_credentials` | warning | At startup, and on each reload except for `hash_below_floor`, the configuration causes credentials to be refused, with the cause in `reason` |
| `server.config.overridden`          | info    | At startup, the [initial settings](Configuration.md#initial-settings) give a value other than the default that the directory does not serve; the entry is in `dn` and the settings in `settings` |
| `server.config.schema_replaced`     | warning | At startup and on each reload, an [added schema](Schema.md#adding-a-schema) is used in place of definitions the server ships |
| `server.concurrency_limited`        | warning | At startup, the configuration limits how many clients the server can serve at once, with the cause in `reason` |

| Event                               | Key                                                         | Notes                                                     |
|-------------------------------------|-------------------------------------------------------------|-----------------------------------------------------------|
| `server.config.refuses_credentials` | `reason`                                                    | `confidentiality_unsatisfiable` or `replication_confidentiality_unsatisfiable` when binds or replication require TLS that no listener offers, or `hash_below_floor` when the password scheme hashes below the manager and node minimum. |
| `server.config.overridden`          | `dn`, `settings`                                            | The stored entry whose values are served instead, and the attributes that differ, never their values. |
| `server.config.schema_replaced`     | `definitions`                                               | The names of the shipped definitions that are not used.   |
| `server.config.schema_replaced`     | `broken_definitions`                                        | The names of the other shipped definitions that refer to one that is missing as a result. |
| `server.concurrency_limited`        | `reason`                                                    | What limits concurrency; see [Concurrency Limits](Configuration.md#concurrency-limits). |
| `server.concurrency_limited`        | `requested_workers`                                         | The worker count that was configured.                     |
| `server.concurrency_limited`        | `open_file_limit`, `descriptors_per_client`                 | The open-file limit, and the open files each client holds. |
| `server.concurrency_limited`        | `memory_limit`, `max_held_request_size`, `max_request_size` | The memory limit, what requests may hold at once, and the largest request allowed, in bytes. |
| `server.concurrency_limited`        | `recommended_memory_limit`                                  | The least memory limit a server process needs, in bytes.  |
| `server.concurrency_limited`        | `server_memory_limit`, `requested_memory_limit`             | The memory set for the whole server, and the share of it a process asked PHP for, in bytes. |
| `server.concurrency_limited`        | `sqlite_heap_limit`, `connection_minimum`                   | The SQLite heap limit, and the least one connection needs, in bytes. |
| `server.concurrency_limited`        | `watched_stream_limit`, `max_connections`                   | The open files PHP can wait on at once, and the connections the server accepts. |

### Server Lifecycle and Reload

| Event                            | Level   | Fires when                                                |
|----------------------------------|---------|-----------------------------------------------------------|
| `server.started`                 | info    | The server is listening and accepting clients             |
| `server.start_refused`           | error   | The configuration, or a file already at the unix socket path, kept the server from starting, with the cause in `reason` and the exception |
| `server.accept_failed`           | error   | Accepting failed; retried unless the error was unexpected |
| `server.accept_recovered`        | info    | Accepting connections works again                         |
| `server.process.lost`            | error   | A server process ended unexpectedly or could not start, and is replaced |
| `server.process.restart_delayed` | warning | A process serving clients waited before restarting, after ending within 10 s of starting |
| `server.reload.applied`          | info    | A reload signal replaced the configuration                |
| `server.reload.failed`           | error   | A reload failed and the current configuration was kept    |
| `server.reload.ignored`          | info    | A reload signal arrived with nothing configured to reload |
| `server.reload.not_adopted`      | error   | A server process could not adopt the reloaded configuration and serves no clients until a reload succeeds |
| `server.shutdown.started`        | info    | A shutdown signal was received, a pool worker started after the pool began stopping, or the server can no longer accept clients |
| `server.shutdown.draining`       | info    | The server stopped accepting and is waiting on open connections |
| `server.shutdown.forced`         | warning | Connections still open past the shutdown timeout were closed |
| `server.shutdown.completed`      | info    | The server has stopped                                    |

| Event                            | Key                                       | Notes                                                     |
|----------------------------------|-------------------------------------------|-----------------------------------------------------------|
| `server.start_refused`           | `reason`, `socket`                        | `configuration` when the server cannot run with its configuration, or `socket_not_writeable` or `socket_not_removable` for a file already at the unix socket path, with that path in `socket`. |
| `server.accept_recovered`        | `failures`                                | Accepts that failed before it recovered.                  |
| `server.process.lost`            | `reason`, `signal`, `exit_code`           | `killed` by the `signal`, `exited` with the `exit_code`, `error` when it reported one, or `not_started`. |
| `server.process.restart_delayed` | `consecutive_failures`, `backoff_seconds` | How many processes in a row ended soon after starting, and how long this one waited: 0.5 s at first, doubling up to 30 s. |
| `server.reload.ignored`          | `reason`                                  | `no_reloader` or `unsupported`.                           |
| `server.reload.not_adopted`      | `reason`                                  | `restarted` or `applied_elsewhere`.                       |
| `server.shutdown.started`        | `reason`                                  | In place of a `signal`: `ctrl_c` for Ctrl+C on Windows, `pool_stopping` for a pool worker that started after the pool began stopping, or `accept_failed` when the server can no longer accept clients. |
| `server.shutdown.forced`         | `active_connections`                      | The connections force closed.                             |

### Client Connections

| Event                           | Level   | Fires when                                                |
|---------------------------------|---------|-----------------------------------------------------------|
| `server.client.connected`       | info    | A client connected                                        |
| `server.client.rejected`        | warning | A client was turned away, because the connection limit was reached, the server is shutting down, or it could not be started |
| `server.client.tls_failed`      | warning | TLS could not be negotiated with an LDAPS client          |
| `server.client.timed_out`       | notice  | A client took too long and its connection was closed, with what timed out in `reason` |
| `server.client.error`           | error   | An unhandled error ended a client connection              |
| `server.client.notify_failed`   | warning | Telling a client that the server is going away failed     |
| `server.client.closed`          | info    | A client connection closed                                |
| `server.client.reload_followed` | info    | An open client connection was told to follow a reloaded configuration (PCNTL; under Swoole, open connections follow their worker's reload) |

| Event                     | Key               | Notes                                                     |
|---------------------------|-------------------|-----------------------------------------------------------|
| `server.client.rejected`  | `reason`          | `connection_limit`, `shutting_down` or `not_started`.     |
| `server.client.rejected`  | `max_connections` | The connection limit reached.                             |
| `server.client.timed_out` | `reason`          | `idle` when the client sent nothing, `read` when a request took too long to arrive, or `write` when the client stopped reading. |
| `server.client.timed_out` | `reason_message`  | Human-readable diagnostic.                                |

### Background Tasks and Metrics

| Event                                | Level   | Fires when                                                |
|--------------------------------------|---------|-----------------------------------------------------------|
| `server.task.started`                | info    | A long-lived background task, such as the replica sync daemon, started |
| `server.task.failed`                 | error   | A background task, such as journal retention, threw an error or could not be started; or a long-lived one, such as the replica sync daemon, was killed or ended before shutdown |
| `server.task.restarted`              | warning | A long-lived background task restarted after a failure    |
| `server.task.stopped`                | info    | A long-lived background task stopped at shutdown          |
| `server.metrics.snapshot_failed`     | warning | Publishing the cn=monitor snapshot started failing (PCNTL) |
| `server.metrics.snapshot_recovered`  | info    | Publishing the cn=monitor snapshot works again (PCNTL)    |
| `server.metrics.channel_unavailable` | info    | A forked process (a client connection or a background task) could not report its metrics to cn=monitor (PCNTL) |

| Event                   | Key                                                   | Notes                                                     |
|-------------------------|-------------------------------------------------------|-----------------------------------------------------------|
| `server.task.*`         | `task`                                                | The background task's name.                               |
| `server.task.failed`    | `reason`                                              | `error`, `not_started`, `killed` or `exited`.             |
| `server.task.failed`    | `signal`, `exit_code`                                 | The signal that killed the task's process, or the code it exited with when known (PCNTL). |
| `server.task.restarted` | `restarts`, `consecutive_failures`, `backoff_seconds` | Restarts by this process, failures in a row within 60 s of starting, and the wait: 0.5 s doubling to 30 s, none after a longer run. |

### Seeding and Journal

| Event                          | Level   | Fires when                                                |
|--------------------------------|---------|-----------------------------------------------------------|
| `storage.import.entry_skipped` | info    | While seeding with `setSkipExisting()`, an entry already at that DN was left untouched |
| `storage.import.completed`     | info    | Seeding committed, carrying the entries added and skipped |
| `storage.import.failed`        | warning | Seeding was rolled back, carrying how far it got          |
| `storage.journal.pruned`       | info    | Journal retention removed records                         |
| `storage.journal.prune_failed` | warning | Journal retention failed                                  |
| `storage.journal.audit_failed` | error   | A committed change could not be written to the audit sink |

| Event                                               | Key                                | Notes                                                     |
|-----------------------------------------------------|------------------------------------|-----------------------------------------------------------|
| `storage.import.completed`, `storage.import.failed` | `entries_added`, `entries_skipped` | Counts for the batch. On a failure they say how far it got before the rollback. |
| `storage.journal.audit_failed`                      | `seq`, `reason`                    | The journal seq of the change not written, or of the first one not written when reading them failed. `reason` is `not_retained` when retention removed the change before it was written. |

### Replication and Nodes

| Event                                     | Level   | Fires when                                                |
|-------------------------------------------|---------|-----------------------------------------------------------|
| `server.replica.sync_failed`              | warning | A replica's sync attempt failed; it is retried, after a backoff unless it is reloading the content |
| `server.replica.sync_halted`              | error   | A replica stopped syncing until a restart: its primary sent an entry it cannot hold |
| `server.replica.idle_reconnect`           | info    | A persisting replica heard nothing from its primary for the idle timeout and is reconnecting; not counted as a failure |
| `server.replica.forward_failed`           | warning | A replica could not forward password policy state to its primary; it is retried after a backoff |
| `server.replica.credentials_refused`      | warning | The primary refused every password a replica has; its node may be disabled or need [its password set](Replication.md#rotating-a-replicas-password) |
| `server.replica.password_rotated`         | info    | A replica changed its own password on its primary         |
| `server.replica.rotation_failed`          | warning | A replica asked to change its own password could not, or got no answer; it is tried again after five minutes while still asked |
| `ldap.sync.entry_skipped`                 | warning | An entry was left out of a content synchronization: by a provider for an unusable entryUUID, or by a replica for a DN not encoded as UTF-8 |
| `ldap.sync.history_diverged`              | warning | A provider sent a sync consumer a full refresh because the consumer had read changes the provider no longer has, such as after a restore from a copy of its database |
| `server.config.not_adopted`               | warning | A server could not adopt the shared configuration, or the section or rule of it in `dn`, and why in `reason` |
| `server.config.node_taken_over`           | warning | At startup, a provider took over a read-only node registered under its id and dropped that node's password; the entry is in `dn` |
| `server.config.node_refused`              | notice  | A node's bind was refused or its session ended, the entry in `dn` and why in `reason` |
| `server.config.credential_policy_refused` | notice  | A read-only node's [credential policy](Replication.md#credential-policy) refused an account, the account in `dn` and why in `reason` |

| Event                                                         | Key                             | Notes                                                     |
|---------------------------------------------------------------|---------------------------------|-----------------------------------------------------------|
| `server.replica.*`                                            | `primary`                       | The primary the replica syncs from: each configured server with its port, or the socket path for a unix socket. |
| `server.replica.*`                                            | `base_dn`                       | `cn=shared` on events of the replica's sync of the shared configuration; absent on those of its data sync. |
| `server.replica.sync_failed`                                  | `reason`, `unplaced`            | `error` when the attempt threw, with the exception context, or `unplaced_entries` when replicated entries could not be placed and the content is reloaded, with their DNs in `unplaced`. |
| `server.replica.sync_failed`                                  | `state`, `consecutive_failures` | The state the sync failed in (`connecting`, `refreshing` or `persisting`), and the failures since it last made progress, this one included. |
| `server.replica.sync_failed`, `server.replica.forward_failed` | `backoff_seconds`               | How long the daemon waits before trying again.            |
| `server.replica.sync_halted`                                  | `reason`, `dn`, `state`         | `outside_naming_context` for an entry outside every naming context the replica declares, `server_owned_context` for one within a context the server owns such as `cn=config`, `cross_context_move` for one moved from one of its naming contexts into another, `outside_shared_configuration` for one outside `cn=shared` sent to the sync of the shared configuration, or `not_a_node` when the provider refuses that sync to an identity it lets sync but that is not a registered node (`dn` is then `cn=shared`); with the entry's DN in `dn` and the state the sync halted in. |
| `server.replica.rotation_failed`                              | `reason`                        | `bind_not_rotatable` when the replica does not bind by a password it can change, `upstream_unprotected` when its connection is not encrypted and verified, or `error` when the attempt threw, with the exception context. |
| `ldap.sync.history_diverged`                                  | `seq`                           | The journal seq the consumer's cookie said it had read up to. |
| `server.config.not_adopted`                                   | `dn`, `reason`                  | The entry, and why: `incomplete` for `cn=shared` until a refresh of it completes, `missing` when the replica holds no copy of the section, `invalid` when it holds a value the server does not accept, or `skipped` when an access rule that only allows does and is left out, the last two with the exception context. |
| `server.config.node_taken_over`                               | `dn`                            | The node.                                                 |
| `server.config.node_refused`                                  | `dn`, `reason`                  | The node, and why: `removed` when no node is registered at the entry, `changed` when a session's node was registered again or its password changed, `below_floor` when a password stored for it hashes below this server's [minimum hash costs](Configuration.md#passwordconfigsethashlimits), `disabled`, `not_yet_valid` or `no_longer_valid` for the state of its own entry, `on_replica` when this server is a replica, or `unprotected` when it bound over a connection that [replication confidentiality](Configuration.md#requireconfidentiality-1) refuses. |
| `server.config.credential_policy_refused`                     | `dn`, `reason`, `attribute`     | The refused account, and why: `denied_group`, `denied_subtree` or `not_allowed` by the policy; `administrator` for an administrator; `reserved_context` for an entry under `cn=config` or `cn=shared`; `account_not_local` when the node holds no entry for it; `unresolved_deny` or `unusable_policy` when a policy value cannot be used; `own_node_missing` or `policy_unreadable` when the node cannot read its own entry; `administrators_undecided` or `undecided` when a check failed. `attribute` names the policy attribute, when one applies. |

## Event Context Shape

Every event carries a structured `context` array with a stable shape. These keys are shared by many events:

| Key                                                        | Source                                                             | Notes                                                                                              |
|------------------------------------------------------------|--------------------------------------------------------------------|----------------------------------------------------------------------------------------------------|
| `event`                                                    | always                                                             | The event's name, for filtering. The log message is a readable sentence describing it.             |
| `message_id`                                               | per-request events                                                 | LDAP message ID — correlates server log lines with the client's view.                              |
| `control_oids`                                             | per-request events                                                 | List of the control OIDs the request was processed with (empty list when none). A control denial lists the control denied. |
| `subject`                                                  | events with a bound identity                                       | Sub-array with `username` and (if authenticated) `dn`. Omitted for events with no acting identity. |
| `target`                                                   | events that act on an entry                                        | Sub-array; shape varies by event.                                                                  |
| `operation`                                                | write events                                                       | One of `add`, `modify`, `delete`, `modify_dn`, `password_modify`.                                  |
| `result_code`                                              | failure events                                                     | LDAP result code from the caught `OperationException`.                                             |
| `reason`                                                   | failure events                                                     | Human-readable diagnostic from the exception, unless the event's area lists its values.            |
| `rule`                                                     | events for a request an access rule refused, a session it ended, or a change to a stored rule | The rule's name, never sent to the client. The server's own rules start with `built-in:`, and `built-in:no-rule` means no rule allowed the request. Left out when the rule has no name. |
| `worker_id`, `child_pid`, `signal`                         | `server.*` events                                                  | The Swoole worker, the PCNTL client process, and the signal that caused the event.                 |
| `pid`, `conn_id`, `remote_ip`                              | connection scope                                                   | Auto-merged into every event from the runner's `ConnectionContext`. `remote_ip` is left out for a unix socket. |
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
what the [Event Catalog](#event-catalog) documents.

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
