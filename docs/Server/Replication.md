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
    * [What Is Sent](#what-is-sent)
    * [Hidden Entries](#hidden-entries)
    * [Search Limits](#search-limits)
* [Poll vs Listen](#poll-vs-listen)
* [Retention](#retention)
* [Origin and Cookies](#origin-and-cookies)
* [Operational Notes](#operational-notes)
* [Read-Only Replica](#read-only-replica)
    * [Requirements](#requirements)
    * [How It Works](#how-it-works-1)
    * [Shared Configuration](#shared-configuration)
    * [Before the First Refresh](#before-the-first-refresh)
    * [Rotating a Replica's Password](#rotating-a-replicas-password)
    * [When a Sync Halts](#when-a-sync-halts)
    * [Restoring the Provider](#restoring-the-provider)
    * [Monitoring a Replica](#monitoring-a-replica)
    * [Writes Are Refused](#writes-are-refused)
    * [Security: Two Gates, and ACLs Do Not Replicate](#security-two-gates-and-acls-do-not-replicate)
    * [Password Policy](#password-policy)

## Quick Start

Sync needs three things: a provider role, a storage that supports it, and the sync control granted in access control. The
sync control is privileged, so it is the one access-control addition sync requires. Your normal operation and attribute
rules are unchanged, and they still have to permit the search over the base being synced.

A FreeDSx [replica](#read-only-replica) bound as its registered node already has the grant under the default rules. The
grant below is for other consumers.

A consumer must connect over TLS, StartTLS or a unix socket, or its sync and its bind as a node are refused with
`confidentialityRequired`. See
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

// The one sync-specific grant: the privileged sync control, for the consumer's account over the base to sync.
$syncGrant = ControlRule::allow(
    Subject::dn('cn=consumer,dc=example,dc=com'),
    Target::subtree('dc=example,dc=com'),
    Control::OID_SYNC_REQUEST,
);

// Add that grant to your directory's AclRules (see the Access Control page for the rest).
$aclRules = $myAclRules->append($syncGrant);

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
| Fiber | One process, one fiber per connection | Any storage, including in-memory. It serves consumers but cannot run a replica. |

In short, the persistent listen mode is available when either the runner serves every connection from one process or the
storage is shared across processes.

## Access Control

The content-sync control (OID `1.3.6.1.4.1.4203.1.9.1.1`) is privileged, so it is denied unless a
[control rule](Access-Control.md#control-rules) grants it, as shown in the [Quick Start](#quick-start). The identity
must also be allowed to search the base being synced.

### What Is Sent

Nothing under `cn=config` or `cn=shared` can be synced, with one exception: a registered node may sync `cn=shared`, the
settings and node registry every server shares, whatever the access rules grant. A node's bind state is not sent, and a
sync filter cannot select on it.

A registered node receives full entries, including attributes hidden from searches such as `userPassword`, except the
password hashes a read-only node's [credential policy](#credential-policy) withholds. Any other sync identity receives
only what its own search of the base would return. A replica bound as another account holds only what that account can
read.

The operational attributes computed on every read, `entryDN`, `hasSubordinates`, `subschemaSubentry` and
`pwdPolicySubentry`, are never sent (RFC 4533 §4.2). A replica computes its own and does not store them if a provider
sends them.

Every entry sent carries its entryUUID, and a change to an attribute the identity cannot read still sends the entry.

### Hidden Entries

Entries the sync identity cannot search are not sent. An entry that becomes hidden from it, or leaves the synced
content, is sent as a delete named by the last DN where the identity could see it, and not at all if it never could.
Changes to the access rules, or to the groups they name, are not sent and do not end a running sync. After one that
changes what a restricted sync identity can see, remove the replica's checkpoint to have it reload.

If the rules hide every entry a full refresh found, a registered node is refused with `insufficientAccessRights`, so a
replica keeps its copy.

### Search Limits

A refresh is not held to the provider's search size, lookthrough or time limits
([maxSearchSize](Configuration.md#maxsearchsize),
[maxSearchLookthrough](Configuration.md#maxsearchlookthrough),
[maxSearchTimeLimit](Configuration.md#maxsearchtimelimit) and the per-identity
[setSearchLimitRules](Configuration.md#setsearchlimitrules)), as a replica must copy everything in its scope. A size or
time limit the consumer itself requests still applies to the refresh, but not to the persist stage after it. A size
limit counts the entries sent, not the deletes sent together as one set of entryUUIDs.

## Poll vs Listen

The consumer chooses how it reads; the provider supports both:

* Poll: the consumer receives the current content, or the changes since its saved cookie, and the request then ends.
  This works on every runner with any journaling storage.
* Listen: the request stays open and the server sends changes as they happen. This needs the runner-or-storage
  condition described above. While a listen is idle, the server sends a periodic keepalive that advances the consumer's
  cookie and lets the server notice a consumer that has gone away. Unrelated operations sent during a sync are refused
  with an `operationsError`.

## Retention

The journal grows with every write, so bound it with a retention policy in the
[initial settings](Configuration.md#initial-settings):

```php
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use FreeDSx\Ldap\Server\Config\Stored\ReplicationSettings;

$retention = new RetentionPolicy(
    maxRecords: 1_000_000,               // ceiling on retained records (null for no count limit)
    maxAgeSeconds: ((60 * 60) * 24) * 7, // age horizon, here seven days (null for no age limit)
);

$initialSettings->setReplication(new ReplicationSettings(retention: $retention));
```

Set either limit, both, or neither. The default policy keeps everything. A record becomes eligible for removal once it
fails either limit. After the first start the limits are [stored](Configuration.md#stored-replication-settings), where
the manager can change them without a restart.

A retention sweep runs about every sixty seconds on every runner, and prunes when a limit is set. It runs off to the
side so it does not block new connections. A prune that removes records writes a `storage.journal.pruned` entry to the
event log with the count and duration. See [Logging](Logging.md).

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

A FreeDSx server can run as a read-only replica of a FreeDSx provider. It serves reads from a local copy of the
directory and keeps that copy in step with the provider over RFC 4533. Register the replica on the provider as a
`read-only` [node](Configuration.md#registered-nodes) named by its id, then give it a `ConsumerConfig` saying how to
reach the provider. Its own listener and storage are configured as usual.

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

// A file checkpoint lets the replica resume across restarts (the default is in-memory).
$checkpoint = new FileReplicationCheckpoint(AtomicFile::fromPath('/var/lib/freedsx/replica.cookie'));

$consumerConfig = new ConsumerConfig(
    (new ClientOptions())
        ->setServers(['provider.example.com'])
        ->setPort(636)
        ->setUseSsl(true)
        ->setBaseDn('dc=example,dc=com'),
    $checkpoint,
);

// Bind as the replica's registered node with the secret generated for it (Operations::bindSasl() for SASL).
$consumerConfig->setBind(Operations::bind('cn=edge1,cn=nodes,cn=shared', $generatedNodeSecret));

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

The base DN on the primary `ClientOptions` is the subtree the replica mirrors, and must fall within what the provider
lets the node sync. A replica can bind with SCRAM-SHA-256 instead when the provider offers it.

The provider keeps the SASL mechanism a replica last bound with in its node's `freeDSxNodeBindMechanism`, and refuses to
remove that mechanism from the [allowed ones](Configuration.md#stored-auth-settings) with `unwillingToPerform`. First
change how the replica binds, or remove its registration.

### Requirements

A replica refuses to start unless:

* it binds as its own node, by DN and password or by SASL ([setBind](Configuration.md#setbind));
* its connection is encrypted and verifies the provider's certificate
  ([setUseStartTls](Configuration.md#setusestarttls), [setSslCaCert](../Client/Configuration.md#setsslcacert)), or is a
  unix socket;
* its base DN is the root or one of its naming contexts;
* it uses PDO [storage](Configuration.md#storage) (SQLite or MySQL);
* its checkpoint file, if any, can be read and written.

`ConsumerConfig::setRequireUpstreamConfidentiality(false)` lifts the connection check, for a trusted link only.

### How It Works

The replica performs an initial refresh, then listens for changes and applies them verbatim, keeping the provider's
UUIDs and timestamps. It checkpoints its cookie to resume where it left off, removes what a full refresh no longer
sends, and reconnects with a bounded backoff that resets once a refresh completes. A provider silent for the
[idle timeout](Configuration.md#setidletimeout-1) is reconnected to without counting a failure.

When restoring a provider from a backup, keep its entryUUIDs, as `dump()` and `seed()` do. Replicas match entries by
entryUUID, and replace every entry on their next full refresh from a provider with new ones.

### Shared Configuration

A second sync, on its own connection, mirrors the whole of `cn=shared` (the stored settings, the registered nodes and
the password policies) whatever the data sync's base, and keeps its cookie in `cn=sync,cn=config`. A replica refuses
every node's bind, as nodes bind only to their provider, and is not sent the nodes' passwords.

The replica serves the provider's [stored settings](Configuration.md#directory-stored-configuration) in place of its
own [initial settings](Configuration.md#initial-settings). Until it can adopt them all, it answers `unavailable` to all
but the rootDSE, `cn=monitor` and the manager, and logs `server.config.not_adopted`.

### Before the First Refresh

Until its data sync completes a refresh, a replica answers `unavailable` to every bind but an anonymous one and the
manager's, and to any request carrying Proxied Authorization. It does so again after a restart that changes the sync's
base or filter.

Once ready, a replica stays ready through later refreshes, including the full one each restart runs on the default
in-memory checkpoint. Changes made on the provider meanwhile, removals from groups and deletions included, apply only
once that refresh completes. A file checkpoint lets a restart resume instead.

### Credential Policy

A replica applies the [credential policy](Configuration.md#credential-policy) on its own node entry to every bind,
Proxied Authorization and SASL authorization identity. The provider does not send it the password hashes of accounts
the policy refuses. A refused account is answered as an unknown name and logs
`server.config.credential_policy_refused`. The manager is always admitted; the
[administrators](Access-Control.md#administrators) never are. Changes apply
to the next request, while sessions already bound keep their identity. A change to who is in one of these groups,
directly or through a nested group, is sent to each replica; one that was away refreshes in full.

The policy's groups and subtrees, and the administrators group, must lie within the replica's sync base and filter. A
value the replica cannot resolve, including a group that is not a group class, refuses rather than admits, and a
missing administrators group or node entry refuses every account but the manager. A custom password authenticator's
own errors reach the client unchanged.

### Rotating a Replica's Password

A replica changes its own password when the manager sets `freeDSxNodeRotationRequested` on its
[node entry](Configuration.md#registered-nodes). It must bind by password, simple or by SASL PLAIN or SCRAM-SHA-256,
over a connection that meets the [requirements](#requirements) even where they are lifted. The new password is derived
from the configured one and a value in the replica's database, so neither one alone reveals it. Have the server
generate the configured password, and keep it as it is after a rotation. A rotation that fails logs
`server.replica.rotation_failed` and is tried again every five minutes.

A replica that logs `server.replica.credentials_refused`, such as after losing its database, recovers once the manager
sets the node's password to the configured one. Rotation is not a remedy for a compromised replica: disable or remove
its node, or register it with a new password.

### When a Sync Halts

A sync stops until a restart, logged as `server.replica.sync_halted`, when the provider sends what the replica cannot
hold:

* an entry outside every naming context the replica declares;
* an entry within a context the server owns, such as `cn=config`;
* a move of an entry from one of its naming contexts into another;
* to the shared configuration sync, an entry outside `cn=shared`, or a refusal of an identity it lets sync but that is
  not a registered node.

The other sync keeps running, and the replica keeps serving what it holds. If the shared configuration sync halted
during a refresh, a restart leaves the replica [unavailable](#shared-configuration).

### Restoring the Provider

A provider may be restored from a copy of its database, such as a SQLite file or a MySQL snapshot. A replica that had
read changes the restore lost is sent a full refresh, which removes them, and the provider logs
`ldap.sync.history_diverged`. A replica can hold a few changes past the checkpoint it saved, and those are kept if the
copy was taken just before them. To be sure after a restore, or whenever a replica may have diverged, stop the replica
and delete its checkpoint file: it starts over with a full refresh. A replica that changed its password since the copy
may need [its password set](#rotating-a-replicas-password).

### Monitoring a Replica

With [cn=monitor](Monitoring.md) enabled, a replica reports the state of its data sync in `replicaState`, with
`replicaLastSuccessTime`, `replicaLastFailureTime` and `replicaConsecutiveFailures`. A healthy replica reads
`persisting` with 0 consecutive failures, and a halted one reads `stopped` until it is restarted.

### Writes Are Refused

Client writes (add, modify, delete, rename, password modify) are referred to the provider, or refused with
`unwillingToPerform` after `ConsumerConfig::setReferWrites(false)`. The one exception is the manager changing the
replica's own [entries in `cn=config`](Configuration.md#directory-stored-configuration), its password included. In
process, `seed()` fails and `applyChanges()` refuses all but those changes, as the next refresh would sweep away
anything written locally.

### Security: Two Gates, and ACLs Do Not Replicate

Access control is enforced on each side, and FreeDSx ACL is server configuration that does not replicate:

* On the provider, what the node may search bounds what reaches the replica. An entry moved out of it is removed there.
  Only a rule that names nodes applies to a node. An entry hidden from `Subject::anyone()` still reaches the replica.
* On the replica, its own rules bound what its clients see. A looser policy there can expose what the provider
  would not.

Configure and review both. To keep part of the directory from one replica, deny that node the search on the provider:

```php
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;

$aclRules = $myAclRules->prepend(OperationRule::deny(
    Subject::node('edge1'),
    Target::subtree('ou=finance,dc=example,dc=com'),
    OperationType::Search,
));
```

### Password Policy

A replica takes its [default policy](Password-Policy.md#the-default-policy) from the provider and ignores one set in its
own initial settings. It applies the provider's lockout, expiry and grace state, and its bind failures and grace logins
count across the whole cluster. A brute-force attempt spread over several replicas is caught the same as one against a single server.

The default rules grant registered nodes what this and their sync need. Access rules built with `AclRules::fromEmpty()`
must add it with `RulePresets::replicaGrants()`, after `RulePresets::credentialProtection()`. Keep replicas behind
connection rate limiting, as cluster-wide lockout is not instantaneous.
