# Directory Synchronization (Provider)

The server can act as an RFC 4533 content-synchronization provider. It records every write in an append-only change
journal and serves those changes to sync consumers, so a client (or a downstream replica) can track the directory and
stay in step with it.

This page covers standing up and operating the provider side. For consuming sync as a client, see
[SyncRepl](../Client/SyncRepl.md).

Sync is off by default.

* [Quick Start](#quick-start)
* [How It Works](#how-it-works)
* [Linked Attributes](#linked-attributes)
* [Storage and Runner Requirements](#storage-and-runner-requirements)
* [Access Control](#access-control)
* [Poll vs Listen](#poll-vs-listen)
* [Retention](#retention)
* [Origin and Cookies](#origin-and-cookies)
* [Operational Notes](#operational-notes)
* [Read-Only Replica](#read-only-replica)

## Quick Start

Sync needs three things: a provider role, a storage that supports it, and the sync control granted in access control. The
sync control is privileged, so it is the one access-control addition sync requires. Your normal operation and attribute
rules are unchanged, and they still have to permit the search over the base being synced.

A FreeDSx [replica](#read-only-replica) bound as its registered node already has the grant under the secure default. The
grant below is for other consumers.

A consumer must connect over TLS, StartTLS or a unix socket, or its sync is refused with `confidentialityRequired`. See
[Stored Replication Settings](Configuration.md#stored-replication-settings) to lift this.

```php
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\ServerOptions;

// The one sync-specific grant: the privileged sync control, over the base to sync.
$syncGrant = ControlRule::allow(
    Subject::authenticated(),
    Target::subtree('dc=example,dc=com'),
    Control::OID_SYNC_REQUEST,
);

// Add that grant to your directory's AclRules (see the Access Control page for the rest).
$aclRules = $myAclRules->appendControlRules($syncGrant);

// A database whose storage is visible across connections (see Storage and Runner Requirements below).
$databaseConfig = DatabaseConfig::forSqlite(
    '/var/lib/freedsx/directory.sqlite',
    ['dc=example,dc=com'],
);

$options = (new ServerOptions(
    databaseConfig: $databaseConfig,
    replicationConfig: ReplicationConfig::forProvider(new NodeId('dc1')),
))
    ->setAclRules($aclRules);

$server = new LdapServer($options);
```

A consumer can now run a sync against the server.

## How It Works

While a journal is kept, every write (add, modify, delete, and rename) appends one record to it in the same
transaction as the write, so a change and its journal record are committed together. Each record carries an increasing
sequence number, the configured origin, a timestamp, the entry's UUID and DN, and, for deletes, a copy of the removed
entry.

A consumer presents a cookie, which is a marker of how far it has already read. The server then sends the changes that
came after that point. The journal is the single source behind sync and change auditing. A consumer can also receive a
delete for an entry it never held, such as one added and then removed since its cookie, and should ignore it.

Each entry changed since the cookie is sent once, as it is now, in the order of its latest change. An entry that needs
another one added or renamed since the cookie is sent after it: the entry now holding its parent DN, and those its
linked attributes name. A parent always comes first: a link leading back beneath a new entry, directly or through
other new entries, arrives before the entry it names. A link can also name an entry renamed while the changes are sent,
which arrives with the next ones. A consumer applying changes strictly in order can still meet a conflict when entries
swap DNs, or when a DN is freed and taken again since the cookie.

## Linked Attributes

A change record covers only the entry written. Deleting or renaming an entry also changes the
[linked attributes](Schema.md#linked-attributes) that name it, and a membership change also changes the member's
`memberOf`. None of those other entries gets a change record.

A FreeDSx replica applies the same rules in its own storage and stays in step. Any other consumer has to do the same, or
run a full refresh. A consumer's filter should also not depend on a linked attribute or back-link, such as
`(memberOf=cn=admins,dc=example,dc=com)`. An entry that joins or leaves the group is not reported to it.

## Storage and Runner Requirements

Every built-in storage option records changes for sync. A custom storage adapter has to support change journaling to
take part. The constraint that matters is cross-connection visibility. A consumer needs to see writes made on other
connections, which means the recorded changes must be visible to whichever process is serving those connections.

| Runner | Concurrency model | What to use |
| --- | --- | --- |
| PCNTL (default) | One forked child process per connection | A storage that is shared across processes, such as SQLite or MySQL. In-memory storage is private to each child, so the server refuses this pairing at startup. |
| Swoole | One process, one coroutine per connection | Any storage, including in-memory, since everything shares one process. |

In short, the persistent listen mode is available when either the Swoole runner is in use or the storage is shared
across processes.

## Access Control

The content-sync control (OID `1.3.6.1.4.1.4203.1.9.1.1`) is treated as a privileged control by default, so it is
denied unless access control explicitly grants it. Simple allow/deny access control denies all privileged controls, so
you need rule-based access control. Add one control rule that grants the sync control, as shown in the
[Quick Start](#quick-start); everything else about your policy, including which identities may search the base being
synced, is your normal configuration. See [Access Control](Access-Control.md).

Nothing under `cn=config` or `cn=shared` can be synced, with one exception: a registered node may sync `cn=shared`, the
settings and node registry every server shares, whatever the access rules grant. A node's bind state is not sent, and a
sync filter cannot select on it.

A sync consumer receives full entries, including attributes that are hidden from ordinary searches such as
`userPassword`, because a replica has to be a faithful copy. The sync control is the privileged gate that decides this,
so grant it only to identities you trust with the whole directory. Attribute read rules like the secure default's
`userPassword` restriction still apply to normal searches by that identity; they do not trim what replication sends.

The operational attributes computed on every read, `entryDN`, `hasSubordinates` and `subschemaSubentry`, are never sent
(RFC 4533 §4.2). A replica computes its own and does not store them if a provider sends them.

A full refresh is not held to the provider's search lookthrough or time limits
([setMaxSearchLookthrough](Configuration.md#setmaxsearchlookthrough),
[setMaxSearchTimeLimit](Configuration.md#setmaxsearchtimelimit) and the per-identity
[setSearchLimitRules](Configuration.md#setsearchlimitrules)), as a replica must copy everything in its scope. A time
limit the consumer itself requests still applies.

Entries the sync identity cannot search are not sent. An entry that becomes hidden from it, or leaves the synced
content, is sent as a delete named by the last DN where the identity could see it, and not at all if it never could.
This follows changes to the entry itself. Changing the access rules, or the groups they name, announces nothing. After
a change that hides or reveals entries for a restricted sync identity, remove the replica's checkpoint to have it
reload. A sync identity with full access is not affected.

## Poll vs Listen

The consumer chooses how it reads; the provider supports both:

* Poll: the consumer receives the current content, or the changes since its saved cookie, and the request then ends.
  This works on both runners with any journaling storage.
* Listen: the request stays open and the server sends changes as they happen. This needs the runner-or-storage
  condition described above. While a listen is idle, the server sends a periodic keepalive that advances the consumer's
  cookie and lets the server notice a consumer that has gone away. Unrelated operations sent during a sync are refused
  with an `operationsError`.

## Retention

The journal grows with every write, so bound it with a retention policy on the journal configuration:

```php
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;

$retention = new RetentionPolicy(
    maxRecords: 1_000_000,               // ceiling on retained records (null for no count limit)
    maxAgeSeconds: ((60 * 60) * 24) * 7, // age horizon, here seven days (null for no age limit)
);

$options->setChangeJournalConfig(new ChangeJournalConfig(retention: $retention));
```

Set either limit, both, or neither. The default policy keeps everything. A record becomes eligible for removal once it
fails either limit. After the first start the limits are [stored](Configuration.md#stored-replication-settings), where
the manager can change them without a restart.

A retention sweep runs about every sixty seconds on both runners, and prunes when a limit is set. It runs off to the
side so it does not block new connections. It runs as a short-lived forked child under PCNTL, or a background
coroutine under Swoole. A prune that removes records writes a `storage.journal.pruned` entry to the event log with the count and
duration. See [Logging](Logging.md).

There is a sizing trade-off. Pruning moves the oldest point the journal can still serve. A consumer whose saved cookie
is older than that point cannot be brought up to date incrementally, so it receives a full refresh on its next sync.
Choose retention limits that cover the longest window a consumer might be offline.

On a PDO backend the journal lives in tables that are part of the storage schema. See
[Database Schema](Database-Schema.md) for creating and managing it.

## Origin and Cookies

Every provider and replica has a `NodeId`, its name in the topology. It is 1 to 64 letters, digits, hyphens or
underscores other than `local`, and the same name in any case. Give each server a stable one of its own:

```php
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;

$options->setReplicationConfig(ReplicationConfig::forProvider(new NodeId('dc1')));
```

The cookie itself is opaque. It stands for the server that issued it and a position in the change history. Consumers
save it and resume with it. Neither side should read or build it by hand; treat it as a token handed out by the server.

## Operational Notes

* Enabling sync with a journaling storage is what records changes. The access-control grant is what exposes the feed to
  clients. A working provider needs both.
* The journal record is written inside the same transaction as the change, so there is no separate flush to coordinate
  and no window where a change is stored without its record.
* Consuming the feed: a client uses the [SyncRepl](../Client/SyncRepl.md) helper to poll or listen.
* Sync has no dedicated `cn=monitor` counters yet.

## Read-Only Replica

A FreeDSx server can run as a read-only replica of a provider. It serves reads from a local copy of the directory and
runs a background daemon that keeps that copy in step with the provider over RFC 4533. Client writes to a replica are not
accepted; by default they are referred to the provider.

First register the replica on the provider as a `read-only` [node](Configuration.md#registered-nodes) named by the
replica's id. The replica binds to the provider as that node, which the secure default allows to sync and forward
password policy state.

A `ConsumerConfig` describes how to reach and authenticate to the provider. Pass it as the replication role on the
server options. The replica's own listener and storage are configured as usual.

```php
use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\System\Files\AtomicFile;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\FileReplicationCheckpoint;
use FreeDSx\Ldap\ServerOptions;

// Persist the sync cookie so the replica resumes across restarts (the default is in-memory).
$checkpoint = new FileReplicationCheckpoint(AtomicFile::fromPath('/var/lib/freedsx/replica.cookie'));

$consumerConfig = new ConsumerConfig(
    (new ClientOptions())
        ->setServers(['provider.example.com'])
        ->setPort(636)
        ->setUseSsl(true)
        ->setBaseDn('dc=example,dc=com'),
    $checkpoint,
);

// Bind as the node registered for this replica on the provider (a simple bind here; Operations::bindSasl() for SASL).
$consumerConfig->setBind(Operations::bind('cn=edge1,cn=nodes,cn=shared', 'a-node-secret'));

$options = new ServerOptions(
    databaseConfig: DatabaseConfig::forSqlite(
        '/var/lib/freedsx/replica.sqlite',
        ['dc=example,dc=com'],
    ),
    replicationConfig: ReplicationConfig::forReplica(
        new NodeId('edge1'),
        $consumerConfig,
    ),
);

(new LdapServer($options))->run();
```

The base DN on the primary `ClientOptions` is the subtree the replica mirrors. It must fall within the provider's sync
grant for the replica's bind identity, and be the root (an empty base) or exactly one of the replica's declared naming
context suffixes. The replica refuses to start otherwise.

**Note**: A file checkpoint's directory must exist and be writable by the server, and an existing checkpoint file must
be readable. The replica refuses to start otherwise, since it could neither resume from nor record its progress.

A replica syncing from the root must also declare each of the provider's naming contexts. Its sync stops until a
restart, logged as `server.replica.sync_halted` with the entry's DN, when the provider sends:

* an entry outside every naming context the replica declares;
* an entry within a context the server owns, such as `cn=config` (only a foreign provider sends one);
* a move of an entry from one of the replica's naming contexts into another.

A halted replica keeps serving what it already holds.

### How It Works

The replica serves client reads and runs the sync daemon as a managed background task. The daemon connects to the
provider, performs an initial refresh, then listens for changes and applies them verbatim to the replica's storage,
preserving the provider's UUIDs and timestamps. It checkpoints its cookie so it resumes where it left off, reconciles
deletions on a full refresh, and reconnects with bounded backoff if the connection drops. The backoff starts over from
its shortest delay once a refresh completes. Changes are applied as a leaf; the replica does not re-journal them.

When restoring a provider from a backup, keep its entryUUIDs, as `dump()` and `seed()` do. Replicas match entries by
entryUUID: a provider with new ones looks like a new directory to them, and their next full refresh replaces every entry.

### Shared Configuration

A replica also syncs the whole of `cn=shared` from its provider (the stored settings and the registered nodes), whatever
base its data sync uses. This sync runs on its own connection, as the same node, and keeps its cookie in
`cn=sync,cn=config` in the replica's storage. A replica does not create `cn=shared` itself.

A node registered on the provider can bind to the replica once its entry arrives.

If the provider sends this sync an entry outside `cn=shared`, the sync stops until a restart, logged as
`server.replica.sync_halted`. The data sync keeps running.

### Monitoring a Replica

With [cn=monitor](Monitoring.md) enabled, a replica reports where its sync stands in `replicaState`, alongside
`replicaLastSuccessTime`, `replicaLastFailureTime` and `replicaConsecutiveFailures`. A healthy replica reads `persisting`
with 0 consecutive failures. The success time moves when a refresh completes or a change arrives. A replica whose sync
halted (`server.replica.sync_halted`) reads `stopped` until it is restarted.

A replica that hears nothing from its provider for the [idle timeout](Configuration.md#setidletimeout-1) reconnects,
which catches a connection that went silent without being closed. A provider that sends nothing while idle is
reconnected to once per timeout without counting a failure. A provider that cannot be reached fails the reconnect,
which counts.

### Writes Are Refused

Any client write to a replica (add, modify, delete, rename, password modify) is refused. By default it is returned as a
referral to the provider. Call `ConsumerConfig::setReferWrites(false)` to reject it with `unwillingToPerform` instead.
The one exception is the replica's own configuration: its manager may change the
[configuration entries it stores](Configuration.md#directory-stored-configuration), its own password included. Reads,
binds, compares, and StartTLS are served normally.

In-process writes are refused for the same reason, since the provider owns the content and the next refresh would sweep
away anything written locally. `seed()` fails on a replica, and `applyChanges()` refuses every record but a change to
the replica's own configuration entries. Apply other changes to the provider and let them replicate.

### Storage Requirement

A replica requires PDO storage (SQLite or MySQL) on either runner. Any other storage fails at startup. The reasons:

* The sync daemon writes continuously, and only PDO storage updates a single entry without rewriting the rest.
* Password-policy state is written and read by different processes, so it needs storage they share.
* A replica is expected to keep its copy across restarts rather than refresh from scratch.

### Security: Two Gates, and ACLs Do Not Replicate

Access control is enforced independently on each side, and FreeDSx ACL is server configuration that does not replicate:

* On the provider, the read access granted to the replica's bind identity bounds what data reaches the replica. An
  entry moved where that identity cannot search is removed from the replica.
* On the replica, its own access control bounds what clients reading from it may see. A replica with a more permissive
  policy than the provider can expose data the provider would not.

Because the two are separate, configure and review both. A replica does not inherit the provider's policy.

To keep part of the directory from one replica, deny that node the search on the provider:

```php
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;

$aclRules = $myAclRules->prependOperationRules(OperationRule::deny(
    Subject::node('edge1'),
    Target::subtree('ou=finance,dc=example,dc=com'),
    OperationType::Search,
));
```

### Password Policy

With a password policy enabled, a replica applies the provider's lockout, expiry, and grace state. Bind failures and
grace logins against the replica count toward the account's lockout and grace limit across the whole cluster. A
brute-force attempt spread over several replicas is caught the same as one against a single server.

To turn this on:

- Enable a password policy on both the provider and the replica with `PasswordConfig::setPolicy(...)`.
- Bind the replica as its registered node, as shown above. Only a registered node may forward.
- Give the replica PDO storage (SQLite or MySQL), as every replica requires.

The secure default grants registered replicas what forwarding needs. Access rules built with `AclRules::fromEmpty()`
must add it with `withReplicaGrants()`, after `withCredentialProtection()`.

Cluster-wide lockout is not instantaneous, so keep replicas behind connection rate limiting. If the provider is not a
FreeDSx server, the replica still enforces the lockout state it receives but does not contribute its own.
