LDAP Server Configuration
================

* [General Options](#general-options)
    * [ServerOptions:setLogger](#setlogger)
    * [ServerOptions:setEventLogPolicy](#seteventlogpolicy)
    * [AuthSettings:requireAuthentication](#requireauthentication)
    * [AuthSettings:allowAnonymous](#allowanonymous)
    * [AuthSettings:requireConfidentiality](#requireconfidentiality)
* [Network Configuration](#network-configuration)
    * [NetworkConfig:setIp](#setip)
    * [NetworkConfig:setPort](#setport)
    * [NetworkConfig:setUnixSocket](#setunixsocket)
    * [NetworkConfig:setTransport](#settransport)
    * [NetworkConfig:setIdleTimeout](#setidletimeout)
    * [NetworkConfig:setWriteTimeout](#setwritetimeout)
    * [NetworkConfig:setRequestReadTimeout](#setrequestreadtimeout)
    * [NetworkConfig:setSocketAcceptTimeout](#setsocketaccepttimeout)
    * [NetworkConfig:setMaxConnections](#setmaxconnections)
    * [NetworkConfig:setMaxRequestSize](#setmaxrequestsize)
    * [NetworkConfig:setMaxAnonymousRequestSize](#setmaxanonymousrequestsize)
    * [NetworkConfig:setMaxRequestElements](#setmaxrequestelements)
    * [NetworkConfig:setMaxHeldRequestSize](#setmaxheldrequestsize)
    * [TLS](#tls)
        * [NetworkConfig:setUseSsl](#setusessl)
        * [NetworkConfig:setSslCert](#setsslcert)
        * [NetworkConfig:setSslCertKey](#setsslcertkey)
        * [NetworkConfig:setSslCertPassphrase](#setsslcertpassphrase)
        * [NetworkConfig:setMinTlsVersion](#setmintlsversion)
        * [NetworkConfig:setSslCiphers](#setsslciphers)
        * [NetworkConfig:setClientCertificates](#setclientcertificates)
        * [NetworkConfig:setSslCaCert](#setsslcacert)
        * [NetworkConfig:setSslHandshakeTimeout](#setsslhandshaketimeout)
* [Request Limits](#request-limits)
* [Storage](#storage)
    * [ServerOptions:setDatabaseConfig](#setdatabaseconfig)
    * [DatabaseConfig:setNamingContexts](#setnamingcontexts)
* [Authentication](#authentication)
    * [ServerOptions:setPasswordAuthenticator](#setpasswordauthenticator)
    * [ServerOptions:setIdentityResolver](#setidentityresolver)
    * [PasswordConfig:setStorage](#passwordconfigsetstorage)
    * [PasswordConfig:setHashLimits](#passwordconfigsethashlimits)
    * [PasswordSettings:allowPreHashedPasswords](#allowprehashedpasswords)
    * [PasswordSettings:reportAccountLock](#reportaccountlock)
    * [PasswordSettings:maxPasswordValues](#maxpasswordvalues)
    * [PasswordSettings:lastSuccessPrecision](#lastsuccessprecision)
* [Schema](#schema)
    * [SchemaConfig:setSources](#schemaconfigsetsources)
    * [SchemaConfig:setValidationMode](#schemaconfigsetvalidationmode)
    * [SchemaConfig:setLoadMode](#schemaconfigsetloadmode)
* [RootDSE Options](#rootdse-options)
    * [ServerOptions:setDseAltServer](#setdsealtserver)
    * [ServerOptions:setDseVendorName](#setdsevendorname)
    * [ServerOptions:setDseVendorVersion](#setdsevendorversion)
* [Search Limits](#search-limits)
    * [SearchLimitSettings:maxSearchSize](#maxsearchsize)
    * [SearchLimitSettings:maxSearchTimeLimit](#maxsearchtimelimit)
    * [SearchLimitSettings:maxSearchPageSize](#maxsearchpagesize)
    * [SearchLimitSettings:maxSearchLookthrough](#maxsearchlookthrough)
    * [SearchLimitSettings:maxSearchPagedLookthrough](#maxsearchpagedlookthrough)
    * [SearchLimitSettings:maxSearchVlvLookthrough](#maxsearchvlvlookthrough)
    * [SearchLimitSettings:maxPagingSessions](#maxpagingsessions)
    * [SearchLimitSettings:maxLinkedValues](#maxlinkedvalues)
* [Entry Limits](#entry-limits)
    * [EntryLimitSettings:maxAttributeValues](#maxattributevalues)
    * [EntryLimitSettings:maxValueBytes](#maxvaluebytes)
    * [EntryLimitSettings:maxEntryBytes](#maxentrybytes)
* [Directory Stored Configuration](#directory-stored-configuration)
    * [Initial Settings](#initial-settings)
    * [Stored Search Limits](#stored-search-limits)
    * [Stored Search Limit Rules](#stored-search-limit-rules)
    * [Stored Entry Limits](#stored-entry-limits)
    * [Stored Access Settings](#stored-access-settings)
    * [Stored Access Rules](#stored-access-rules)
    * [Stored Auth Settings](#stored-auth-settings)
    * [Stored Password Settings](#stored-password-settings)
    * [Stored Replication Settings](#stored-replication-settings)
    * [Registered Nodes](#registered-nodes)
* [Directory Synchronization](#directory-synchronization)
    * [ServerOptions:setReplicationConfig](#setreplicationconfig)
    * [ReplicationSettings:pollInterval](#pollinterval)
    * [ReplicationSettings:requireConfidentiality](#requireconfidentiality-1)
    * [ServerOptions:setChangeJournalConfig](#setchangejournalconfig)
* [Read-Only Replica](#read-only-replica)
    * [ConsumerConfig:setBind](#setbind)
    * [ConsumerConfig:setUseStartTls](#setusestarttls)
    * [ConsumerConfig:setReferWrites](#setreferwrites)
    * [ConsumerConfig:setFilter](#setfilter)
    * [ConsumerConfig:setReconnectBackoff](#setreconnectbackoff)
    * [ReplicationSettings:forwardInterval](#forwardinterval)
    * [ConsumerConfig:setIdleTimeout](#setidletimeout-1)
* [SASL Options](#sasl-options)
    * [AuthSettings:saslMechanisms](#saslmechanisms)
    * [AuthSettings:requireCertificateFingerprint](#requirecertificatefingerprint)
    * [AuthSettings:certificateMapping](#certificatemapping)
    * [ServerOptions:setExternalCredentialMapper](#setexternalcredentialmapper)

The LDAP server is configured through a `ServerOptions` object. The configuration object is passed to the server
on construction:

```php
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\NetworkConfig;

$options = (new ServerOptions(
    DatabaseConfig::forSqlite(
        '/var/lib/myapp/ldap.sqlite',
        ['dc=example,dc=com'],
    ),
    NetworkConfig::withPort(33389),
))
  ->setDseAltServer('dc2.local');

$ldap = new LdapServer($options);
```

The following documents these various configuration options and how they impact the server.

## General Options

------------------
#### setLogger

Specify a PSR-3 compatible logging instance to use. The server emits structured audit events
(bind outcomes, authorization details, schema violations, etc.) through this logger. See
[Server Logging](Logging.md) for the full event catalog and log properties.

You can also set the logger on your options instance before running the server:

```php
use FreeDSx\Ldap\ServerOptions;

// with your current options instance
$options->setLogger($logger);
```

**Default**: `null`

------------------
#### setEventLogPolicy

Tune which catalogued events the server emits. By default, security-relevant events are on
(bind outcomes, ACL denials, schema violations, StartTLS, Notice of Disconnect); high-volume
per-operation success events are off and opt-in via `withAuditTrail()`. Full exception traces
on `ldap.session.disconnect_notice` events are also opt-in via `withExceptionTraces()`.

```php
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;

$options = (new ServerOptions($databaseConfig))
    ->setEventLogPolicy(EventLogPolicy::default()->withAuditTrail());
```

See [Server Logging](Logging.md) for the full event catalog, the context-key reference, and
the policy API.

**Default**: `EventLogPolicy::default()`

------------------
#### requireAuthentication

An [`AuthSettings`](#initial-settings) value for whether authentication (bind) should be required before an operation is
allowed.

> [!NOTE]
> Certain LDAP operations implicitly do not require authentication: StartTLS, RootDSE requests, WhoAmI

**Default**: `true`

------------------
#### allowAnonymous

An [`AuthSettings`](#initial-settings) value for whether anonymous binds should be allowed. Governs both RFC 4513
mechanisms: an anonymous bind (empty DN and password) and an unauthenticated bind (a DN with an empty password). Either
way the connection ends up anonymous, so the DN carries no authorization.

Reading the RootDSE needs no bind at all, so leaving this off does not prevent discovery.

**Default**: `false`

------------------
#### requireConfidentiality

An [`AuthSettings`](#initial-settings) value for how much of a session the server refuses to serve over an unprotected
connection.

```php
use FreeDSx\Ldap\Server\Config\ConfidentialityRequirement;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;

$auth = new AuthSettings(requireConfidentiality: ConfidentialityRequirement::CredentialBind);

$initialSettings->setAuth($auth);
```

| Value            | Effect                                                                              |
|------------------|-------------------------------------------------------------------------------------|
| `None`           | Nothing is refused, including a password sent in the clear.                          |
| `CredentialBind` | Refuses simple binds and SASL binds other than EXTERNAL. Anonymous reads still work. |
| `AllOperations`  | Refuses every request apart from StartTLS, Unbind and Abandon.                       |

A connection satisfies the requirement when it is encrypted, through either `setUseSsl` or a completed StartTLS, or
when the transport is a unix socket. Configure [TLS](#tls) before turning this on, otherwise a unix transport is the
only way left to satisfy it.

A provider's sync and password policy forwards have their own requirement; see
[ReplicationSettings:requireConfidentiality](#requireconfidentiality-1).

**Default**: `ConfidentialityRequirement::None`

## Runner Configuration

The process model lives on `FreeDSx\Ldap\Server\Config\RunnerConfig`, passed as the third constructor argument to
`ServerOptions` or set with `setRunnerConfig()`. It selects the runner and, for Swoole, how many worker processes
accept connections.

```php
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Server\Config\RunnerConfig;

$options = new ServerOptions(
    $databaseConfig,
    $networkConfig,
    // One worker per available CPU, up to 16. Pass a count for a fixed number, or 1 for a single process.
    RunnerConfig::forSwoole(),
);
```

`RunnerConfig::forPcntl()` selects the forking runner, which is also the default. `RunnerConfig::forFiber()` serves every
connection from one process without an extension.

#### setMode

`RunnerMode::Pcntl` forks a process per connection and is not available on Windows. `RunnerMode::Swoole` handles each connection in
its own coroutine and requires the Swoole extension. `RunnerMode::Fiber` handles each connection in a PHP fiber.

**Default**: `RunnerMode::Pcntl`

#### setWorkers

Worker processes the Swoole runner accepts on. `1` runs a single process. `0` auto-detects, honouring container CPU
limits rather than the host total, and stops at 16 workers. Set a count to run more. The forking runner ignores this,
since it already spans cores by forking. The Fiber runner always runs one process.

> [!NOTE]
> Only Linux spreads new connections across several workers; elsewhere, such as on macOS, one worker receives
> them all.

**Default**: `1`

#### setMemoryLimit

The memory, in bytes, the server's processes may use together. `null` sets no limit, leaving only PHP's `memory_limit`
for each process. A reload does not change it.

```php
RunnerConfig::forSwoole()->setMemoryLimit(2_147_483_648);
```

* **Swoole:** the processes share it evenly, and auto-detection runs only as many workers as fit. It limits PHP's own
  memory, and connections hold more outside of it.
* **Fiber:** the same for its one process, with a quarter kept for the [query workers](#setmaxqueryworkers) unless the
  directory is in memory.
* **PCNTL:** the server accepts only as many connections as fit, even when
  [setMaxConnections](#setmaxconnections) is higher. At the defaults, 2 GiB fits about 115, or about 170 with opcache
  turned on (`opcache.enable_cli=1`).

The server refuses to start only when the limit cannot fit one connection or one request of the largest size allowed.
See [Sizing](Sizing.md) for what to set it to and what it leaves out.

**Default**: `null`

#### setFiberStackSize

The stack, in bytes, that each connection runs on. Only the Fiber runner uses it, in place of PHP's `fiber.stack_size`.
A reload does not change it.

```php
RunnerConfig::forFiber()->setFiberStackSize(1_048_576);
```

The default leaves plenty of room for the server itself. Raise it only if your own code, such as an authenticator, nests
hundreds of calls through built-in PHP functions. The smallest size allowed is `131072` (128 KiB).

On Windows every connection takes its whole stack at once, and a smaller size leaves memory for more clients.

**Default**: `262144` (256 KiB)

#### setMaxQueryWorkers

The most processes that read from the database at the same time. Only the Fiber runner uses them, to serve other clients
while a query runs. They start when needed. A query waits when all of them are busy.

```php
RunnerConfig::forFiber()->setMaxQueryWorkers(16);
```

With MySQL every query runs in one of them. With SQLite only searches that can take long do, such as sorted ones.

Writes run on up to 4 more with MySQL, and on one more with SQLite. A reload does not change these numbers.

**Default**: `8`

### Choosing a runner

|                                     | PCNTL                                              | Swoole                                                               | Fiber                                              |
|-------------------------------------|----------------------------------------------------|----------------------------------------------------------------------|----------------------------------------------------|
| Process model                       | A process forked for each connection               | A fixed set of workers, each serving many connections                | One process serving every connection               |
| A request that is CPU-heavy         | Delays only its own client                         | Delays every other client on the same worker until it finishes       | Delays every other client until it finishes        |
| Memory for each open connection     | About 9.5 MiB, or 3.5 MiB with opcache             | About 0.65 MiB, or 0.4 MiB when [tuned](Sizing.md#the-memory-allocator-on-linux) | About 0.07 MiB                         |
| CPU to accept a connection and bind | About 6 ms, mostly the fork                        | About 0.5 ms                                                         | About the same as Swoole                           |
| Connections                         | Up to [setMaxConnections](#setmaxconnections)      | Up to [setMaxConnections](#setmaxconnections)                        | The same on PHP 8.6, fewer [before it](#connections-on-the-fiber-runner) |
| In-memory directory                 | Refused at startup                                 | Supported                                                            | Supported                                          |
| Proxy or replica                    | Supported                                          | Supported                                                            | Refused at startup                                 |
| Requires                            | The pcntl and posix extensions; not Windows        | The Swoole extension                                                 | On Windows, the sockets extension; elsewhere, the pcntl extension for [signals](#signals) |

A CPU-heavy request is one that runs without waiting on the network or disk, such as a bind that verifies an argon2id
or bcrypt password (10 to 20 ms of CPU for argon2id, the default scheme) or a search returning hundreds of entries. On
the Fiber runner a read from SQLite counts as one too, except for the searches that a [query worker](#setmaxqueryworkers)
runs.

Prefer PCNTL when binds are frequent and passwords are hashed with argon2id or bcrypt, or when a steady response time
for small reads matters most. Prefer Swoole for many concurrent or mostly idle connections, clients that connect often,
binds against cheaper password schemes, or an in-memory directory. Prefer Fiber for the same when one process is enough
or the Swoole extension is not available.

The figures were measured on Linux over plain LDAP with SQLite storage and a simple bind. See [Sizing](Sizing.md) for
more on memory.

> [!NOTE]
> These numbers may vary slightly based on your environment and setup.

### Connections on the Fiber runner

Before PHP 8.6, a process can wait on at most 1,024 open files at once. The Fiber runner then accepts about 960 clients,
even when [setMaxConnections](#setmaxconnections) is higher. Set it no higher than that to start without the
[warning](#concurrency-limits). It accepts fewer once many requests have been in progress at the same time.

On Windows before PHP 8.6, it accepts about 250 clients.

### Which backends can use more than one worker

Workers are separate processes, so a directory can only be served by several of them when its entries live outside the
process. Anything else is clamped back to a single worker with a logged warning.

| Storage | Multiple workers | Why |
| --- | --- | --- |
| SQLite or MySQL (`DatabaseConfig::forSqlite()`, `forMysql()`) | Yes | The database is the shared state |
| In-memory (`DatabaseConfig::inMemory()`) | No | Entries never leave the process that holds them |

A proxy has no local directory. Only a unix socket limits its workers.

A server or proxy listening on a unix socket is also clamped to a single worker, whatever its storage. Each worker binds
its own listener, and only one can bind the socket's path.

### Concurrency Limits

The server logs `server.concurrency_limited` at startup when its configuration limits how many clients it serves at
once. The `reason` says which of these applies.

**Fewer workers than configured:**

* `storage_not_shareable`: the storage cannot be shared between processes, so one worker runs.
* `unix_socket`: only one worker can bind the unix socket the server listens on.
* `connections_not_spread`: outside Linux, one worker receives every new connection.

**A worker serving many clients in one process runs short before the connection limit:**

* `open_file_limit`: `ulimit -n` is below the open files it needs.
* `memory_limit`: it can run out of memory.
* `storage_blocks_worker`: a SQLite lock wait blocks every client in the worker.

**PHP cannot wait on enough open files at once:**

* `watched_stream_limit`: the server accepts fewer connections than [setMaxConnections](#setmaxconnections) allows, given
  as `max_connections`. See [Connections on the Fiber runner](#connections-on-the-fiber-runner).

**[setMemoryLimit](#setmemorylimit) cannot be met as configured:**

* `server_memory_limit`: it fits fewer connections than [setMaxConnections](#setmaxconnections) allows, so the server
  accepts the lower number, given as `max_connections`.
* `memory_limit_not_applied`: PHP did not apply a process's share, such as when `ini_set` is disabled.

**Memory set aside for requests and storage is too small or unset:**

* `held_request_size`: [setMaxHeldRequestSize](#setmaxheldrequestsize) is smaller than the largest request allowed,
  or requests have no size limit. Also when it is `0` on PCNTL with [setMemoryLimit](#setmemorylimit) set.
* `memory_below_minimum`: `memory_limit` is below the 128M a server process needs at least (see
  [PHP's memory_limit](Sizing.md#phps-memory_limit)).
* `no_memory_limit`: `memory_limit` is `-1`, leaving the held request size at a fixed 512 MiB.
* `sqlite_heap_limit`: the [SQLite heap limit](General-Usage.md#setsqliteheaplimit) is smaller than what one
  connection needs, its page cache plus about 1.25 MiB.

### Signals

| Signal | Single process | Worker pool |
| --- | --- | --- |
| `SIGHUP` | Reloads configuration in place | Ignored by the pool master; send it to **any worker** or the process group to reload every worker in place |
| `SIGUSR1` | Not used | Swoole restarts each worker in turn, which drops paged searches and sync streams; prefer `SIGHUP` |
| `SIGTERM` | Drains, then exits | Every worker drains, then the pool exits; a worker still running 3 s past the shutdown timeout set at startup is killed |
| `SIGINT` / `SIGQUIT` | Drains, then exits | Ends the master at once; sent to the process group (as Ctrl-C does), each worker still drains, but sent to the master alone the workers keep running, so stop a pool with `SIGTERM` |

The Fiber runner needs the pcntl extension to act on signals. Without it, any of them ends the server at once, and only
a change to a [setting stored in the directory](#directory-stored-configuration) reloads it.

On Windows, press Ctrl+Break in the console of the server to reload it and Ctrl+C to drain and exit.

Reloading a pool in place means sending `SIGHUP` to a worker or to the process group rather than to the master alone,
because the pool master cannot forward signals. Every worker follows a reload any one of them receives:

```bash
kill -HUP -$(ps -o pgid= -p "$MASTER_PID" | tr -d ' ')
```

## Network Configuration

The listen socket, timeouts, and TLS settings live on `FreeDSx\Ldap\Server\Config\NetworkConfig`, not on
`ServerOptions`. Reach it either by passing a `NetworkConfig` as the second constructor argument (the database config is
first), or through `getNetworkConfig()` on an existing options instance. `ProxyServerOptions` exposes the same
`getNetworkConfig()` accessor and `new ProxyServerOptions(NetworkConfig)` constructor.

```php
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Server\Config\NetworkConfig;

// On construction, as the second argument.
$options = new ServerOptions(
    $databaseConfig,
    networkConfig: (new NetworkConfig())
        ->setPort(636)
        ->setUseSsl(true),
);

// Or on an existing options instance.
$options->getNetworkConfig()->setPort(636);
```

`NetworkConfig::withPort(int $port): self` is a shortcut for the common port-only case:
`new ServerOptions($databaseConfig, NetworkConfig::withPort(10389))`.

------------------
#### setIp

The IP address to bind and listen to while the server is running. By default it will bind to `0.0.0.0`, which will listen
on all IP addresses of the machine.

**Default**: `0.0.0.0`

------------------
#### setPort

The port to bind to and accept client connections on. By default this is port 389. Since this port is underneath the
first 1024 ports, it will require administrative access when running the server. You can change this to something higher
than 1024 instead if needed.

**Default**: `389`

------------------
#### setUnixSocket

When using `unix` as the transport type, this is the full path to the socket file the client must interact with.

**Default**: `/var/run/ldap.socket`

------------------
#### setTransport

The transport mechanism for the server to use. Use either:

* `tcp`
* `unix`

If using `unix` for the transport you can change set the `unix_socket` to a file path representing the unix socket the clients must connect to.

**Default**: `tcp`

------------------
#### setIdleTimeout

Consider an idle client to timeout after this period of time (in seconds) and disconnect their LDAP session. If set to
-1, the client can idle indefinitely and not timeout the connection to the server.

**Default**: `600`

------------------
#### setWriteTimeout

Disconnect a client whose response send makes no progress for this many seconds (a reader that has stopped draining).
Nothing more is written to it once a write fails. Set to `0` to disable.

**Default**: `30`

------------------
#### setRequestReadTimeout

Disconnect a client whose request takes longer than this many seconds to finish arriving. Set `0` to disable.

```php
$options->getNetworkConfig()->setRequestReadTimeout(60);
```

Raise it if clients on slower links send large requests.

**Default**: `30`

------------------
#### setSocketAcceptTimeout

The number of seconds (fractional) to wait for a new client connection before re-checking server state. Lower values
make the server more responsive to shutdown signals and connection-limit changes at the cost of slightly more CPU usage
in the accept loop.

**Default**: `0.5`

------------------
#### setMaxConnections

The most concurrent client connections the whole server accepts, on every runner. Once reached, further connections
are closed without being served, and `connectionsRejected` in [cn=monitor](Monitoring.md) counts them. Set `0` for no
limit. On PCNTL, [setMemoryLimit](#setmemorylimit) can lower it. So can the
[open files PHP can wait on](#connections-on-the-fiber-runner) on the Fiber runner.

```php
$options->getNetworkConfig()->setMaxConnections(4096);
```

The Pcntl runner forks a process per connection, so this bounds process count rather than memory alone. Pick a value
the host can fork. A worker that serves many clients in one process also needs `ulimit -n` above this limit times the
open files each client holds (up to 3).

**Default**: `1024`

------------------
#### setMaxRequestSize

The largest request, in bytes, the server reads from a client. A larger request is answered with a notice of
disconnection (protocolError) and the connection is closed, which `connectionsRequestSizeExceeded` in
[cn=monitor](Monitoring.md) counts. The proxy server applies it the same way. Set `0` for no limit.

Until a client completes an authenticated bind, the smaller
[setMaxAnonymousRequestSize](#setmaxanonymousrequestsize) applies instead.

```php
$options->getNetworkConfig()->setMaxRequestSize(1_048_576);
```

Raising it also raises the memory a single request can cost a worker. A request is held to
[setMaxRequestElements](#setmaxrequestelements) as well, which a large request of many small values may reach first.

**Default**: `2621440` (2.5 MiB)

------------------
#### setMaxAnonymousRequestSize

The largest request, in bytes, the server reads from a client without an authenticated bind. This covers a client that
has not bound, one that bound anonymously, and one whose last bind failed. A larger request is handled the same way as
one past [setMaxRequestSize](#setmaxrequestsize), which still applies when it is the smaller of the two. Set `0` to
apply only `setMaxRequestSize`.

```php
$options->getNetworkConfig()->setMaxAnonymousRequestSize(0);
```

Set it to `0`, or raise it, if clients write large entries without binding.

**Default**: `262144` (256 KiB)

------------------
#### setMaxRequestElements

The most ASN.1 elements a request may hold. A request with more is answered with a notice of disconnection
(protocolError) and the connection is closed, which `connectionsRequestSizeExceeded` in [cn=monitor](Monitoring.md)
counts. When the extra elements are inside a filter, a control, SASL bind credentials or an extended operation's value,
the request is answered with `ADMIN_LIMIT_EXCEEDED` instead and the connection stays open. Set `0` for no limit.

```php
$options->getNetworkConfig()->setMaxRequestElements(200_000);
```

At the default, one request can carry about 100,000 attribute values. Raise it along with
[setMaxRequestSize](#setmaxrequestsize) if clients send more.

**Default**: `100000`

------------------
#### setMaxHeldRequestSize

The most memory, in bytes, the requests of one process may hold at once. Each process has its own. A request with no room
is answered with `BUSY`, and one that could never fit is refused. Set `0` for no limit.

One identity may hold a quarter of it, but never less than what the largest request allowed holds:

* The identity is the one the connection is bound as, however its DN is spelled.
* Every connection that has not bound, bound anonymously or failed its last bind counts as one identity. Anonymous
  clients can make each other wait.
* With no request size limit, one identity may hold all of it.
* While an identity or the process holds all it may, requests sent during a search are refused with `BUSY` (except
  Abandon, Cancel or Unbind).

The entries a page of a paged search collects before it is written count too. A page ends early with a cookie to
continue from when there is no room for its next entry, and is answered with `BUSY` when there is no room for its first.

A VLV window counts the same way. A window that could never fit is answered with `ADMIN_LIMIT_EXCEEDED`, and one that
finds no room while other responses are held is answered with `BUSY`.

```php
$options->getNetworkConfig()->setMaxHeldRequestSize(134_217_728);
```

**Default**: half of what `memory_limit` leaves once the server is ready, or 512 MiB when there is none. On PCNTL,
[setMemoryLimit](#setmemorylimit) can lower it.

### TLS

The StartTLS and LDAPS settings below are also part of `NetworkConfig`. Configure them on the network config passed to
the `ServerOptions` constructor, or via `getNetworkConfig()`.

```php
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Server\Config\NetworkConfig;

$options = new ServerOptions(
    $databaseConfig,
    networkConfig: (new NetworkConfig())
        ->setUseSsl(true)
        ->setSslCert('/path/to/cert.pem')
        ->setSslCertKey('/path/to/key.pem'),
);
```

------------------
#### setUseSsl

If set to true, and the transport is `tcp`, the server will use an SSL stream to bind to the IP address. This forces clients
to use an encrypted stream only for communication to the server.

> [!NOTE]
> LDAP over SSL, commonly referred to as LDAPS, is not an official LDAP standard. Support is dependent on the client / server specific implementations.

**Default**: `false`

------------------
#### setSslCert

The server certificate to use for clients issuing StartTLS commands to encrypt their TCP session.

> [!NOTE]
> If no certificate is provided clients will be unable to issue a StartTLS operation.

**Default**: `(null)`

------------------
#### setSslCertKey

The server certificate private key. This can also be bundled with the certificate in the `NetworkConfig::setSslCert` option.

**Default**: `(null)`

------------------
#### setSslCertPassphrase

The passphrase needed for the server certificate's private key.

**Default**: `(null)`

------------------
#### setMinTlsVersion

The minimum TLS protocol version the server will negotiate for StartTLS and LDAPS sessions. Provide a
`FreeDSx\Ldap\Server\TlsVersion` case (`Tls1_0`, `Tls1_1`, `Tls1_2`, `Tls1_3`); the server accepts that version and any
higher one. The default rejects the deprecated TLS 1.0 and 1.1 (RFC 8996); lower it explicitly only for legacy clients.

```php
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\TlsVersion;

$network = (new NetworkConfig())
    ->setMinTlsVersion(TlsVersion::Tls1_3);
```

**Default**: `TlsVersion::Tls1_2`

------------------
#### setSslCiphers

The OpenSSL cipher list (in OpenSSL cipher-string format) offered during the TLS handshake.

**Default**: `DEFAULT`

------------------
#### setClientCertificates

Whether clients that connect over TLS are asked for a certificate.

| Value      | Effect                                                                   |
|------------|--------------------------------------------------------------------------|
| `None`     | Clients are never asked for a certificate.                               |
| `Optional` | A client can connect without a certificate. An untrusted one is refused. |
| `Required` | Only a client with a trusted certificate can connect.                    |

```php
use FreeDSx\Ldap\Server\Config\ClientCertificates;
use FreeDSx\Ldap\Server\Config\NetworkConfig;

$network = (new NetworkConfig())
    ->setClientCertificates(ClientCertificates::Optional)
    ->setSslCaCert('/path/to/client-ca.pem');
```

A client can then log in with SASL `EXTERNAL` to an entry that holds the
[fingerprint of its certificate](#requirecertificatefingerprint).

> [!NOTE]
> `Required` does not refuse unencrypted connections. Use [requireConfidentiality](#requireconfidentiality) for that.
>
> The Swoole runner only supports `None`.

**Default**: `ClientCertificates::None`

------------------
#### setSslCaCert

Path to the CA certificates that client certificates are verified with. The server does not start without it when
[setClientCertificates](#setclientcertificates) is `Optional` or `Required`. Any CA in the file can issue a certificate
that names any entry.

To test with a self-signed client certificate, create one and use it as the bundle. The subject is the entry's DN in
reverse order:

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -keyout client.key -out client.crt \
    -subj "/DC=com/DC=example/CN=alice" -addext "basicConstraints=critical,CA:FALSE"
```

> [!NOTE]
> Keep `CA:FALSE`. Without it, the certificate can also sign others the server would trust.

**Default**: `(null)`

------------------
#### setSslHandshakeTimeout

Seconds a TLS handshake may take before the connection is dropped. This bounds a client that connects and then stalls,
which would otherwise hold the connection for the whole idle timeout.

```php
$options->getNetworkConfig()->setSslHandshakeTimeout(10);
```

Raise it if legitimate clients on slow links fail to connect.

**Default**: `5`

## Request Limits

Limits on each request the server reads from a client, which the proxy server applies the same way. A request past one
either ends the connection with a notice of disconnection (protocolError), or is refused with a result code and the
connection stays open.

Configurable:

* **Request size:** 2.5 MiB ([setMaxRequestSize](#setmaxrequestsize)). A larger request ends the connection.
* **Request size before an authenticated bind:** 256 KiB
  ([setMaxAnonymousRequestSize](#setmaxanonymousrequestsize)). A larger request ends the connection.
* **ASN.1 elements:** 100,000 ([setMaxRequestElements](#setmaxrequestelements)). More ends the connection, or is
  refused with `ADMIN_LIMIT_EXCEEDED` when the extra elements are inside a filter, a control, SASL bind credentials or
  an extended operation's value.
* **Time to arrive:** 30 seconds ([setRequestReadTimeout](#setrequestreadtimeout)). A slower request ends the
  connection.
* **Memory held at once:** half of what `memory_limit` leaves once the server is ready, per process
  ([setMaxHeldRequestSize](#setmaxheldrequestsize)), a quarter of it per identity. A request with no room is refused
  with `BUSY`.

Fixed:

* **ASN.1 nesting:** 16 levels.
* **Filter items:** 1,000 in a search or an assertion control, each part of a substring item and each empty AND or OR
  counting as one.
* **Filter nesting:** 30 levels of AND, OR and NOT.
* **Modify changes:** 1,000 per modify request.
* **Selected attributes:** 1,000 in a search, a Pre-Read control or a Post-Read control.
* **Sort keys:** 100 in a sorting control.
* **Controls:** 100 per request.
* **Requests waiting behind a search:** 128 or 64 KiB. More are refused with `BUSY` (except Abandon, Cancel or Unbind).

## Storage

------------------
#### setDatabaseConfig

The directory database: where it is stored and the naming contexts it holds. It is passed as the first `ServerOptions`
constructor argument or set with `setDatabaseConfig()`. Use `DatabaseConfig::forSqlite()`, `forMysql()` or `inMemory()`,
or pass a tuned storage config to the constructor.

```php
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\ServerOptions;

$server = new LdapServer(new ServerOptions(DatabaseConfig::forSqlite(
    '/var/lib/myapp/ldap.sqlite',
    ['dc=example,dc=com'],
)));
```

For the available storage see [Built-In Storage Implementations](General-Usage.md#built-in-storage-implementations),
and for its options see [Tuning a PDO config](General-Usage.md#tuning-a-pdo-config).

**Default**: none, a config must be provided.

------------------
#### setNamingContexts

The naming contexts the database holds: the suffixes every added entry must fall under, such as `dc=example,dc=com`.
They are the last argument of the `DatabaseConfig` constructor and of each factory, and at least one is required;
`setNamingContexts()` replaces them. The RootDSE advertises them in `namingContexts`.

```php
use FreeDSx\Ldap\Server\Config\DatabaseConfig;

$databaseConfig = DatabaseConfig::forSqlite(
    '/var/lib/myapp/ldap.sqlite',
    [
        'dc=example,dc=com',
        'o=acme',
    ],
);
```

Suffixes may not overlap each other, `cn=config`, `cn=shared`, `cn=Subschema`, `cn=monitor` or the root DSE. Changing
them requires a restart; see [Changing the Naming Contexts](Database-Schema.md#changing-the-naming-contexts).

| Write | Result |
|---|---|
| Add outside every context | `unwillingToPerform` |
| Add a suffix's root entry | Allowed without a parent |
| Move into another context, or outside every one | `affectsMultipleDSAs` |
| Delete a suffix's root | Allowed once it has no children (`notAllowedOnNonLeaf` before); the context stays declared |
| Rename a suffix's root, or subtree-delete it | `unwillingToPerform` |

**Default**: none, at least one must be declared.

## Authentication

------------------
#### setPasswordAuthenticator

This should be an object instance that implements `FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface`.
It handles password-based bind authentication for every name but the [manager](Access-Control.md#manager), which is
always checked against its own entry. An identity it returns naming the manager is refused. It has two methods:

* `authenticate(string $name, string $password): AuthenticatedTokenInterface` — called for simple binds
* `getSaslIdentity(string $username, MechanismName $mechanism): ?SaslIdentity` — called for all SASL mechanisms
  (PLAIN, CRAM-MD5, SCRAM-*). Returns the stored passwords and resolved DN, or `null` to reject.

PLAIN accepts a match against any of the returned passwords. Every other mechanism uses the first as the shared
secret. A hash stored there would act as the password itself. The built-in authenticator returns `null` for those
mechanisms when the first stored value is hashed, and a custom one should do the same.

The server resolves an authenticator in this order:

1. An explicit instance set via `setPasswordAuthenticator()`
2. A built-in `PasswordAuthenticator` that resolves the bind name to an entry via the configured
   `BindNameResolverInterface` and verifies the entry's `userPassword` attribute

Use this option when you need to delegate authentication to an external system (a database, an upstream LDAP server,
an identity provider, etc.) without implementing the storage backend interface:

```php
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Backend\Auth\SaslIdentity;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Sasl\Mechanism\MechanismName;

class ExternalAuthenticator implements PasswordAuthenticatableInterface
{
    public function authenticate(
        string $name,
        #[\SensitiveParameter] string $password,
    ): AuthenticatedTokenInterface {
        // Verify the password and return a token representing the bound identity.
    }

    public function getSaslIdentity(
        string $username,
        MechanismName $mechanism,
    ): ?SaslIdentity {
        // Resolve the SASL identity to an entry. Return null to reject the bind.
        // Challenge mechanisms (CRAM-MD5, SCRAM-*) require a plaintext
        // or recoverable password; one-way hashes (bcrypt, argon2) cannot be used.
        return null;
    }
}
```

```php
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\LdapServer;

$server = new LdapServer(
    (new ServerOptions($databaseConfig))
        ->setPasswordAuthenticator(new ExternalAuthenticator())
);
```

> [!NOTE]
> Challenge-based mechanisms (CRAM-MD5, SCRAM-*) require `getSaslIdentity()` to return a
> `SaslIdentity` with a plaintext or recoverable password, or for SCRAM-SHA-256 a stored verifier in the RFC 5803 form
> `SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>`, with or without a `{SCRAM-SHA-256}` prefix. Return `null`
> to reject SASL for that user.

**Default**: `null` (resolved automatically as described above)

------------------
#### setIdentityResolver

This should be an object instance that implements `FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface`.
It controls how the built-in `PasswordAuthenticator` and the Password Modify handler translate a bind name or user
identity into a directory entry.

The resolver is consulted in three places:

- **Simple bind** — translates the raw bind name to an entry for password verification
- **SASL bind** — translates the SASL username to an entry for identity resolution
- **Password Modify** — translates the `userIdentity` field in an RFC 3062 request to the target entry, after
  removing any `dn:` or `u:` prefix

The server always tries `DnBindNameResolver` first (treats the name as a literal DN). It
falls back to the configured resolver or (if none is set) `AttributeSearchBindNameResolver` (searches for an
entry where `uid` equals the name, starting from the directory root).

Configure `AttributeSearchBindNameResolver` when clients bind with a non-DN identifier and your directory uses a
different attribute or a restricted search base:

```php
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\AttributeSearchBindNameResolver;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\LdapServer;

$server = new LdapServer(
    (new ServerOptions($databaseConfig))
        ->setIdentityResolver(
            new AttributeSearchBindNameResolver(
                baseDn: 'ou=People,dc=example,dc=com',
                attribute: 'mail',
            ),
        )
);
```

For fully custom logic, implement `BindNameResolverInterface` and supply it here.

> [!NOTE]
> If you provide a fully custom authenticator via `setPasswordAuthenticator()`, name resolution for bind
> operations is your responsibility and this option has no effect on bind authentication. It still applies to
> Password Modify requests.

**Default**: `AttributeSearchBindNameResolver` searching `uid` from the root (`DnBindNameResolver` is always tried first)

------------------
#### PasswordConfig:setStorage

The scheme a new `userPassword` is stored under, applied on add, modify and Password Modify:
`PasswordStorage::argon2id()`, `PasswordStorage::bcrypt()`, `PasswordStorage::ssha()`,
`PasswordStorage::scramSha256()`, or `PasswordStorage::clear()` to keep it cleartext for the challenge-response SASL
mechanisms. Values already stored keep their own scheme. A governing policy's
[`pwdStorageScheme`](Password-Policy.md#storage-scheme) overrides this default for the entries it covers.

`scramSha256()` stores an RFC 5803 SCRAM-SHA-256 verifier with 15,000 PBKDF2 iterations by default (4,096 to
1,000,000). A password SASLprep refuses is refused with `constraintViolation`.

```php
use FreeDSx\Ldap\Server\Config\PasswordConfig;
use FreeDSx\Ldap\Server\Config\PasswordStorage;

$options->setPasswordConfig(
    (new PasswordConfig())->setStorage(PasswordStorage::argon2id(
        memoryKiB: 19456,
        passes: 2,
    )),
);
```

**Default**: `PasswordStorage::argon2id()`, with 7 MiB of memory, 5 passes and 1 thread

------------------
#### PasswordConfig:setHashLimits

The most work a stored password hash may ask for. A hash over a limit is refused on write and never verifies. Any
password check that meets one logs `ldap.password.hash_over_limits`: a bind, an old password check, or the password
history check. The limits never fall below the configured hashing, or the hashing a policy's `pwdStorageScheme` selects.

`maxPasswordLength` caps the bytes of a password the server verifies, since some schemes cost more the longer it is. A
longer password fails to bind, and a cleartext `userPassword` or Password Modify new password over it is refused with
`constraintViolation`. It cannot be set below 64, the length of a secret generated for a node.

The `min*` limits are the least work a [manager](Access-Control.md#manager) or [node](#registered-nodes) password hash
must ask for. A node's SCRAM-SHA-256 verifier must ask for at least 4096 iterations.

```php
use FreeDSx\Ldap\Server\Config\PasswordConfig;
use FreeDSx\Ldap\Server\Config\PasswordHashLimits;

$options->setPasswordConfig(new PasswordConfig(
    new PasswordHashLimits(
        bcryptCost: 12,
        maxPasswordLength: 256,
    ),
));
```

**Default**: SHA crypt 1,000,000 rounds, bcrypt cost 14, extended DES 1,000,000 rounds, argon2 256 MiB of memory,
memory times passes of 1 GiB and 4 threads, SCRAM-SHA-256 1,000,000 iterations, and passwords of 512 bytes. The
minimums are SHA crypt 5,000 rounds, bcrypt cost 10, and argon2 7 MiB of memory with memory times passes of 35 MiB

------------------
#### allowPreHashedPasswords

A [`PasswordSettings`](#initial-settings) value for whether any writer may store a pre-hashed `userPassword` value, one
starting with a `{SCHEME}` prefix. When off, only [administrators](Access-Control.md#administrators), the manager and
server writes (such as seeding) may. A pre-hashed value the server cannot verify, such as one with an unknown scheme or a
malformed hash, is still stored, and no password binds to it.

**Default**: `false`

------------------
#### reportAccountLock

A [`PasswordSettings`](#initial-settings) value for whether a refused bind reports its reason in the password policy
response control. That covers a bind to an account that is locked, idle or outside its `pwdStartTime` / `pwdEndTime`
window, and the failed bind that locks the account, each reported as `accountLocked`. The diagnostic message is the same
as for a wrong password regardless, and the server logs every refusal.

It is off by default because the reason goes to any client that asks, whatever its password. With it on,
anyone can learn that a name belongs to a real account and that the account is locked, which confirms that an attempt
to lock it out worked. Section 12 of the password policy draft warns about exactly this.

Turn it on when your clients need to tell a person why they cannot sign in, for example a login page that shows "your
account is locked, contact the help desk" instead of a generic failure.

**Default**: `false`

------------------
#### maxPasswordValues

A [`PasswordSettings`](#initial-settings) value for how many `userPassword` values an entry may hold, counting those
under attribute options. A failed simple bind verifies each value it reads. An entry already over the limit keeps its
values but cannot gain more. The core schema also caps `userPassword` at one value across its options (`X-MAX-VALUES`),
so raising this takes a schema override too. An entry already over that cap keeps its passwords, in every validation
mode, and a change to them must leave it within the cap.

**Default**: `1`

------------------
#### lastSuccessPrecision

A [`PasswordSettings`](#initial-settings) value for how many seconds `pwdLastSuccess` may lag behind a successful bind
before it is written again. This stops an account that binds often from writing and replicating a change on every bind.
Set it to `0` to write it on every bind.

**Default**: `60`

## Schema

The schema is configured with a `SchemaConfig`, passed to `ServerOptions` alongside the other configuration
objects. For full documentation, see [Schema Validation](Schema.md).

```php
use FreeDSx\Ldap\Server\Config\SchemaConfig;
use FreeDSx\Ldap\ServerOptions;

$schemaConfig = new SchemaConfig();

$options = new ServerOptions(
    $databaseConfig,
    schemaConfig: $schemaConfig,
);
```

`getSchemaConfig()` returns the config in use, so the defaults can be adjusted without constructing one:

```php
$options = new ServerOptions($databaseConfig);

$options->getSchemaConfig()
    ->addSource(new LdifSchemaSource('/path/to/schema.ldif'));
```

------------------
#### SchemaConfig:setSources

The schemas the server enforces and publishes, merged in the order given. See
[Custom Schema](Schema.md#custom-schema). Use `addSource()` to append to the shipped set rather than replace it.

**Default**: `[SchemaResource::Core, SchemaResource::Nis, SchemaResource::PasswordPolicy]`

------------------
#### SchemaConfig:setValidationMode

How `add`/`modify` writes are validated:

* `Strict` rejects violations
* `Lenient` logs them but allows the write
* `Off` skips schema validation, but the [entry limits](#entry-limits) are still enforced.

See [Validation Mode](Schema.md#validation-mode).

**Default**: `SchemaValidationMode::Strict`

------------------
#### SchemaConfig:setLoadMode

Whether a definition referencing something no source provides fails the load. See
[SchemaLoadMode](Schema.md#schemaloadmode).

**Default**: `SchemaLoadMode::Strict`

## RootDSE Options

The `namingContexts` attribute lists the contexts declared on the [DatabaseConfig](#setnamingcontexts).

------------------
#### setDseAltServer

The altServer attribute for the RootDSE. These should be alternate servers to be used if this one becomes unavailable.

**Default**: `(null)`

------------------
#### setDseVendorName

The vendorName attribute for the RootDSE.

**Default**: `FreeDSx`

------------------
#### setDseVendorVersion

The vendorVersion attribute for the RootDSE.

**Default**: `(null)`

## Search Limits

Server-side caps applied independently of what the client requests. When both the client and server specify a limit, the
stricter value wins. A server value of `0` means no server-side cap, and a negative value is refused.

Limits on the search request itself, such as how many items its filter may hold, are listed under
[Request Limits](#request-limits).

These caps are the `SearchLimitSettings` of the [initial settings](#initial-settings):

```php
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;

$searchLimits = new SearchLimitSettings(
    maxSearchSize: 500,
    maxSearchLookthrough: 20000,
);

$initialSettings->setSearchLimits($searchLimits);
```

------------------
#### maxSearchSize

Maximum number of entries the server will return for any single search. When the cap is reached the server returns a
`SIZE_LIMIT_EXCEEDED` result code and stops sending entries. For a VLV search it caps the window returned, not the list.

**Default**: `1000`

------------------
#### maxSearchTimeLimit

Maximum number of seconds a search operation may run. When exceeded the server returns a `TIME_LIMIT_EXCEEDED` result
code.

**Default**: `120`

> A content synchronization's full refresh is not held to it (see [Replication](Replication.md#search-limits)).

------------------
#### maxSearchPageSize

The maximum number of entries the server will return per page in a paged search. When the client requests a larger
page size, this cap is applied. A page can also hold fewer entries when the memory its client may hold runs out
([setMaxHeldRequestSize](#setmaxheldrequestsize)).

**Default**: `1000`

------------------
#### maxSearchLookthrough

Maximum number of entries the server will examine while evaluating a search before returning an `ADMIN_LIMIT_EXCEEDED`
result code. Unlike the size limit (entries returned), this caps entries inspected, so it bounds an unindexed filter that
scans many entries to return few. Raise it above the largest legitimate subtree a client may scan, or set `0` to disable.

**Default**: `5000`

> Every entry the server examines counts, whether it was examined to evaluate the filter or to decide what the client is
> allowed to see. Each page of a paged search is counted on its own (see `maxSearchPagedLookthrough`).
>
> A VLV search examines every candidate for its list, however small the window it returns. Storage counts some lists
> itself under `maxSearchVlvLookthrough`, and the server walks the rest under the stricter of the two.
>
> A content synchronization's full refresh is not counted (see [Replication](Replication.md#search-limits)).

------------------
#### maxSearchPagedLookthrough

A separate lookthrough cap for paged searches, counted per page. Filling a page examines more candidates than an ordinary
search, so this raises the cap for paging without loosening `maxSearchLookthrough`.

**Default**: `0` (use the regular lookthrough limit)

------------------
#### maxSearchVlvLookthrough

A separate lookthrough cap for the VLV lists storage counts itself, counted over the whole list. It raises the cap for
those lists without loosening `maxSearchLookthrough`.

> The server walks any list SQL cannot fully decide, and every list on in-memory storage, under the stricter of this
> and the regular lookthrough.

**Default**: `0` (use the regular lookthrough limit)

------------------
#### maxPagingSessions

Cap how many paged searches one connection may leave unfinished, since each holds its place in the result until the
connection closes. Starting one past the cap discards the least recently started session, logged as
`ldap.paging.session_evicted`. A client resuming a discarded session is refused with an invalid cookie. A value of `0`
removes the cap.

**Default**: `25`

------------------
#### maxLinkedValues

How many values of a linked attribute, such as `member`, a read returns. Set `0` to remove the bound. An attribute
cut short comes back under a ranged name such as `member;range=0-1499` (see
[Linked Attributes](Schema.md#linked-attributes)).

A [search limit rule](#stored-search-limit-rules) can set it per identity. The Pre-Read and Post-Read controls follow
this server-wide value alone.

**Default**: `(null)` (a bound of 1500 values)

## Entry Limits

How much an entry may hold. These are the `EntryLimitSettings` of the [initial settings](#initial-settings), and a value
of `0` lifts the limit:

```php
use FreeDSx\Ldap\Server\Config\Stored\EntryLimitSettings;

$entryLimits = new EntryLimitSettings(
    maxAttributeValues: 2500,
    maxValueBytes: 16_384,
);

$initialSettings->setEntryLimits($entryLimits);
```

------------------
#### maxAttributeValues

How many values an attribute may hold across its options when its type declares no `X-MAX-VALUES` of its own, `16` at
the least. See [How Many Values an Attribute May Hold](Schema.md#how-many-values-an-attribute-may-hold).

**Default**: `10000`

------------------
#### maxValueBytes

How many bytes a value may take when its type declares no `X-MAX-VALUE-BYTES` of its own, `1024` at the least. See
[How Large a Value or Entry May Be](Schema.md#how-large-a-value-or-entry-may-be).

**Default**: `32768` (32 KiB)

------------------
#### maxEntryBytes

How many bytes an entry may hold, linked attributes aside, `65536` at the least. Every attribute and value also counts a
fixed overhead toward the limit, so an entry of many small attributes or values reaches it sooner than its raw size
suggests. See [How Large a Value or Entry May Be](Schema.md#how-large-a-value-or-entry-may-be).

**Default**: `8388608` (8 MiB)

## Directory Stored Configuration

Some settings are stored as entries beneath `cn=shared`. The first start stores each from the
[initial settings](#initial-settings); after that the stored value wins. The
[manager](Access-Control.md#manager) changes a setting with a modify of its entry, which reloads the server as `SIGHUP`
does. A stored value the server cannot read stops it from starting; repair it by replaying a modify with
[setIgnoreStoredSettings](General-Usage.md#replaying-ldif-changelogs).

The server owns two trees, which only the manager can read or change.

`cn=shared` is sent to the nodes that [sync it](Replication.md#access-control), and holds:

- These settings, which can be modified but not added or deleted
- The [access rules](#stored-access-rules)
- The [search limit rules](#stored-search-limit-rules)
- The [registered nodes](#registered-nodes)
- The [password policies](Password-Policy.md#in-the-directory)

`cn=config` stays with each server, and holds:

- The [manager](Access-Control.md#manager)
- The system password policies

Nothing in them is [dumped](General-Usage.md#dumping-the-directory) without a base DN, and nothing in them can be used
within a linked attribute, except to [assign a password policy](Password-Policy.md#in-the-directory).

### Initial Settings

`InitialSettings` holds the values the directory is first stored with. Once a value is stored, a restart or a reload
keeps it, whatever is set here:

```php
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Server\Config\InitialSettings;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Config\Stored\PasswordSettings;
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;

$initialSettings = (new InitialSettings())
    ->setManagerPassword($hash)
    ->setPasswordPolicy($policy)
    ->setAuth(new AuthSettings(allowAnonymous: true))
    ->setPasswords(new PasswordSettings(reportAccountLock: true))
    ->setSearchLimits(new SearchLimitSettings(maxSearchSize: 500));

$options = new ServerOptions(
    $databaseConfig,
    initialSettings: $initialSettings,
);
```

| Setter               | Value                                                                                    | Default                    |
|----------------------|------------------------------------------------------------------------------------------|----------------------------|
| `setManagerPassword` | The hashed password of the [manager](Access-Control.md#manager)                          | none                       |
| `setPasswordPolicy`  | The [default password policy](Password-Policy.md#the-default-policy), or `null` for none | the standard policy        |
| `setAccess`          | `AccessSettings`, the [administrators](#stored-access-settings) and [access rules](#stored-access-rules) | none |
| `setAuth`            | `AuthSettings`, the [auth settings](#stored-auth-settings)                               | the default of each value  |
| `setPasswords`       | `PasswordSettings`, the [password settings](#stored-password-settings)                   | the default of each value  |
| `setSearchLimits`    | `SearchLimitSettings`, the [search limits](#stored-search-limits) and their [rules](#stored-search-limit-rules) | the default of each value, no rules |
| `setEntryLimits`     | `EntryLimitSettings`, the [entry limits](#stored-entry-limits)                           | the default of each value  |
| `setReplication`     | `ReplicationSettings`, the [replication settings](#stored-replication-settings)          | the default of each value  |

A start logs `server.config.overridden` when a value set here to other than its default is not the one the directory
serves.

A replica stores its own manager password. It uses its other initial settings only until it has its provider's, except
the password policy, which always comes from the provider. Only its manager password is reported as overridden.

### Stored Search Limits

The server-wide [search limits](#search-limits) are stored in `cn=limits,cn=shared`, one attribute per cap.

```ldif
dn: cn=limits,cn=shared
changetype: modify
replace: freeDSxLimitSize
freeDSxLimitSize: 500
-
```

A value that is not an integer is refused with `invalidAttributeSyntax`, and a negative or too large one with
`constraintViolation`.

| Attribute                      | Cap                                                     |
|--------------------------------|---------------------------------------------------------|
| `freeDSxLimitSize`             | [maxSearchSize](#maxsearchsize)                         |
| `freeDSxLimitTime`             | [maxSearchTimeLimit](#maxsearchtimelimit)               |
| `freeDSxLimitPageSize`         | [maxSearchPageSize](#maxsearchpagesize)                 |
| `freeDSxLimitLookthrough`      | [maxSearchLookthrough](#maxsearchlookthrough)           |
| `freeDSxLimitPagedLookthrough` | [maxSearchPagedLookthrough](#maxsearchpagedlookthrough) |
| `freeDSxLimitVlvLookthrough`   | [maxSearchVlvLookthrough](#maxsearchvlvlookthrough)     |
| `freeDSxLimitPagingSessions`   | [maxPagingSessions](#maxpagingsessions)                 |
| `freeDSxLimitLinkedValues`     | [maxLinkedValues](#maxlinkedvalues)                     |

### Stored Search Limit Rules

A rule gives some identities search limits of their own. Each is an entry beneath `cn=limits,cn=shared`, named by its
`cn`. Only the manager can read or change them.

```ldif
dn: cn=hr sync,cn=limits,cn=shared
objectClass: freeDSxLimitRule
cn: hr sync
description: The nightly HR job reads everyone
freeDSxRuleOrder: 100
freeDSxSubjectUser: cn=hr-sync,ou=services,dc=example,dc=com
freeDSxLimitSize: 0
freeDSxLimitLookthrough: 0
```

A rule holds at least one of the [search limit attributes](#stored-search-limits). Its order and who it is for are set
as in an [access rule](#stored-access-rules), with `freeDSxRuleOrder` and the attributes starting with `freeDSxSubject`.
It can't be for `self`.

- Only the first rule that matches applies, the lowest order first. A rule for a group that can't be read is skipped.
- A limit the rule leaves out keeps the server-wide value.
- A limit of `0` lifts the server-wide one. For the paged and VLV lookthroughs, `0` means the regular lookthrough
  applies.
- When the server has a paged or VLV lookthrough, set `freeDSxLimitPagedLookthrough` or `freeDSxLimitVlvLookthrough` in
  the rule too. Its `freeDSxLimitLookthrough` does not replace them.

A rule the server can't use is refused with `constraintViolation`, and a rule can't be renamed. A change applies to new
connections, and is logged as `server.config.limit_rule_changed`.

The [initial settings](#initial-settings) can give the first rules. They are stored on a start that finds no rules in the
directory, once:

```php
use FreeDSx\Ldap\Server\Config\Stored\Limit\SearchLimitRule;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\Server\SearchLimits;

$hrSync = SearchLimitRule::for(
    'hr sync',
    order: 100,
    limits: new SearchLimits(
        maxSearchSize: 0,
        maxSearchLookthrough: 0,
    ),
)->to(RuleSubject::user('cn=hr-sync,ou=services,dc=example,dc=com'));

$initialSettings->setSearchLimits(new SearchLimitSettings(
    maxSearchSize: 500,
    rules: [$hrSync],
));
```

`toEntry()` gives a rule as the entry to add to a running server.

### Stored Entry Limits

The server-wide [entry limits](#entry-limits) are stored in the same entry, `cn=limits,cn=shared`. A value between zero
and the lowest accepted is refused with `constraintViolation`.

| Attribute                     | Limit                                     |
|-------------------------------|-------------------------------------------|
| `freeDSxLimitAttributeValues` | [maxAttributeValues](#maxattributevalues) |
| `freeDSxLimitValueBytes`      | [maxValueBytes](#maxvaluebytes)           |
| `freeDSxLimitEntryBytes`      | [maxEntryBytes](#maxentrybytes)           |

### Stored Access Settings

Who [administers](Access-Control.md#administrators) the directory is stored in `cn=access,cn=shared`.

```ldif
dn: cn=access,cn=shared
changetype: modify
add: freeDSxAccessAdministratorGroup
freeDSxAccessAdministratorGroup: cn=admins,ou=groups,dc=example,dc=com
-
```

| Attribute                         | Holds                                                |
|-----------------------------------|------------------------------------------------------|
| `freeDSxAccessAdministrator`      | The DN of an entry that is an administrator          |
| `freeDSxAccessAdministratorGroup` | The DN of a group whose members are administrators   |

Each takes any number of values. A DN within `cn=config` or `cn=shared` is refused with `constraintViolation`. A change
applies to open connections too, from their next request.

An entry named here, or one above it, can't be deleted, renamed, or moved until the value is removed. Only an
administrator or the manager can add, rename, or move an entry to a DN named here.

> [!NOTE]
> A replica that does not hold a group named here
> [refuses every account but the manager](Replication.md#credential-policy). Name only groups that every replica syncs.

### Stored Access Rules

Each rule of [who may do what](Access-Control.md) is an entry beneath `cn=access,cn=shared`, named by its `cn`. Only the
manager can read or change them.

```ldif
dn: cn=help desk resets,cn=access,cn=shared
objectClass: freeDSxAccessRule
cn: help desk resets
description: The help desk resets passwords for staff
freeDSxRuleOrder: 100
freeDSxRuleEffect: allow
freeDSxSubjectGroup: cn=helpdesk,ou=groups,dc=example,dc=com
freeDSxAccessRight: modify
freeDSxAccessAttribute: userPassword
freeDSxAccessSubtree: ou=people,dc=example,dc=com
```

| Attribute                       | Holds                                                                                         |
|---------------------------------|-----------------------------------------------------------------------------------------------|
| `freeDSxRuleOrder`              | Where the rule is checked, the lowest first. Required.                                        |
| `freeDSxRuleEffect`             | `allow` or `deny`. Required.                                                                  |
| `freeDSxSubjectIdentity`        | Who it is for: `anyone`, `anonymous`, `authenticated`, `self`, `administrators` or `replicas` |
| `freeDSxSubjectUser`            | The DN of an entry it is for                                                                  |
| `freeDSxSubjectUserSubtree`     | The DN of a subtree whose entries it is for                                                   |
| `freeDSxSubjectGroup`           | The DN of a group whose members it is for                                                     |
| `freeDSxSubjectMemberAttribute` | The attribute those groups list members in, `member` by default                               |
| `freeDSxSubjectNode`            | The ID of a [registered node](#registered-nodes) it is for                                    |
| `freeDSxAccessRight`            | A [right](Access-Control.md#rights) it allows or denies                                       |
| `freeDSxAccessPreset`           | A [preset](Access-Control.md#presets) it allows, in place of rights                           |
| `freeDSxAccessEntry`            | The DN of an entry it covers                                                                  |
| `freeDSxAccessSubtree`          | The DN of a subtree it covers, its base included                                              |
| `freeDSxAccessEveryEntry`       | `TRUE` to cover every entry                                                                   |
| `freeDSxAccessAttribute`        | An attribute it covers, or `*` for every one                                                  |
| `freeDSxAccessControlOid`       | The OID of a [control](Access-Control.md#controls) it covers                                  |
| `freeDSxAccessExtendedOid`      | An extended operation it covers: password policy state forwarding                             |

See [Stored Rules](Access-Control.md#stored-rules) for the order rules are checked in, what each right needs, and what
must be granted by name.

A rule the server can't use is refused with `constraintViolation`, and a rule can't be renamed. A change applies to open
connections too, from their next request, and is logged as `server.config.access_rule_changed`.

The [initial settings](#initial-settings) can give the first rules. They are stored on a start that finds no rules in the
directory, once:

```php
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessPreset;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;

$helpDesk = AccessRule::preset(
    'help desk accounts',
    order: 100,
    presets: [AccessPreset::PasswordReset, AccessPreset::AccountStatus],
)
    ->to(RuleSubject::group('cn=helpdesk,ou=groups,dc=example,dc=com'))
    ->on(AccessTarget::subtree('ou=people,dc=example,dc=com'));

$initialSettings->setAccess(new AccessSettings(rules: [$helpDesk]));
```

`toEntry()` gives a rule as the entry to add to a running server.

### Stored Auth Settings

Who may bind, and over what connection, is stored in `cn=auth,cn=shared`.

```ldif
dn: cn=auth,cn=shared
changetype: modify
replace: freeDSxAuthAllowAnonymous
freeDSxAuthAllowAnonymous: TRUE
-
```

| Attribute                        | Setting                                                         |
|----------------------------------|-----------------------------------------------------------------|
| `freeDSxAuthRequired`            | [requireAuthentication](#requireauthentication)                 |
| `freeDSxAuthAllowAnonymous`      | [allowAnonymous](#allowanonymous)                               |
| `freeDSxAuthFingerprintRequired` | [requireCertificateFingerprint](#requirecertificatefingerprint) |
| `freeDSxAuthConfidentiality`     | [requireConfidentiality](#requireconfidentiality)               |
| `freeDSxAuthSaslMechanism`       | [saslMechanisms](#saslmechanisms)                               |
| `freeDSxAuthCertificateMapping`  | [certificateMapping](#certificatemapping)                       |

The first three hold `TRUE` or `FALSE`, and `freeDSxAuthConfidentiality` holds `none`, `credentialBind` or
`allOperations`. Any other boolean is refused with `invalidAttributeSyntax`, and any other requirement with
`constraintViolation`. A requirement other than `none` is also refused with `constraintViolation` when the listener has
neither TLS nor a unix socket, since no connection could then satisfy it, the manager's included.

`freeDSxAuthSaslMechanism` holds one value per mechanism. Without any, SASL is off. An unknown mechanism is refused with
`constraintViolation`.

### Stored Password Settings

How `userPassword` values may be written, what a refused bind reports, how often a successful bind is recorded and
which password policy is the default are stored in `cn=password,cn=shared`. The quality checker and the hashing settings
stay in PHP.

```ldif
dn: cn=password,cn=shared
changetype: modify
replace: freeDSxPasswordReportAccountLock
freeDSxPasswordReportAccountLock: TRUE
-
```

| Attribute                             | Setting                                                              |
|---------------------------------------|----------------------------------------------------------------------|
| `freeDSxPasswordAllowPreHashed`       | [allowPreHashedPasswords](#allowprehashedpasswords)                  |
| `freeDSxPasswordReportAccountLock`    | [reportAccountLock](#reportaccountlock)                              |
| `freeDSxPasswordMaxValues`            | [maxPasswordValues](#maxpasswordvalues)                              |
| `freeDSxPasswordLastSuccessPrecision` | [lastSuccessPrecision](#lastsuccessprecision)                        |
| `freeDSxPasswordDefaultPolicy`        | the [default password policy](Password-Policy.md#the-default-policy) |

The first two hold `TRUE` or `FALSE`, `freeDSxPasswordMaxValues` a whole number of one or more, and
`freeDSxPasswordLastSuccessPrecision` a whole number of zero or more. A value that is not a boolean or an integer is
refused with `invalidAttributeSyntax`, and a number out of its range with `constraintViolation`.

### Stored Replication Settings

How the servers of a topology replicate is stored in `cn=replication,cn=shared`.

```ldif
dn: cn=replication,cn=shared
changetype: modify
replace: freeDSxReplicationRetentionRecords
freeDSxReplicationRetentionRecords: 1000000
-
```

| Attribute                            | Setting                                                                      |
|--------------------------------------|------------------------------------------------------------------------------|
| `freeDSxReplicationConfidentiality`  | [requireConfidentiality](#requireconfidentiality-1)                          |
| `freeDSxReplicationPollInterval`     | [pollInterval](#pollinterval), in milliseconds                               |
| `freeDSxReplicationForwardInterval`  | [forwardInterval](#forwardinterval), in milliseconds                         |
| `freeDSxReplicationRetentionRecords` | the [retention](Replication.md#retention) record limit, `0` for none         |
| `freeDSxReplicationRetentionAge`     | the [retention](Replication.md#retention) age limit in seconds, `0` for none |

`freeDSxReplicationConfidentiality` holds `TRUE` or `FALSE`, the intervals a whole number of one or more, and the
retention limits a whole number of zero or more. A change applies to the next sync or forward, and retention to the
next sweep.

### Registered Nodes

The servers of a replication topology are stored beneath `cn=nodes,cn=shared`, each named by its
[id](Replication.md#origin-and-cookies). A provider registers itself when it starts. The manager adds and deletes the
others on the provider:

```ldif
dn: cn=edge1,cn=nodes,cn=shared
changetype: add
objectClass: freeDSxNode
freeDSxNodeRole: read-only
```

A [Password Modify](General-Usage.md#server-generated-passwords) naming the node and no new password then returns a
64-character secret for it. A node password the manager supplies instead must be at least 32 characters, and never
pre-hashed. Either way the manager needs TLS, StartTLS or a unix socket, as does the node's bind, unless
[replication confidentiality](#requireconfidentiality-1) is lifted.

`freeDSxNodeRole` is `read-write` for a server that takes client writes, or `read-only` for one that refers them. To
rename a node or change its role, register it again. Beyond its password and `description`, the manager can set:

* `pwdAccountLockedTime` to `000001010000Z`, which disables the node until the value is removed.
* `freeDSxNodeRotationRequested` to the current time, which lets the node change its own password once, over TLS,
  StartTLS or a unix socket. A replica [does so by itself](Replication.md#rotating-a-replicas-password).
* A [credential policy](#credential-policy), on a `read-only` node.

Removing a node, disabling it or changing its password ends its open sessions.

The nodes' password policy is `cn=nodes,cn=system policies,cn=config`. It can never lock out a node, or expire or force
a change of its password, and stores only with `scram-sha-256` (the default), `argon2id` or `bcrypt`.

A provider whose id names a `read-only` node takes that entry over as its own and removes its password,
credential policy and any disable or rotation request, logging `server.config.node_taken_over`.

The same record can be replayed offline with [applyChanges()](General-Usage.md#replaying-ldif-changelogs), once the
provider has started for the first time, though offline it must carry a cleartext `userPassword` of at least 32
characters. `seed()` does not register nodes.

#### Credential Policy

A `read-only` node's entry decides which accounts may bind on that node:

```ldif
dn: cn=edge1,cn=nodes,cn=shared
changetype: modify
add: freeDSxCredentialDenyGroup
freeDSxCredentialDenyGroup: cn=admins,ou=groups,dc=example,dc=com
```

* `freeDSxCredentialDenyGroup` and `freeDSxCredentialDenySubtree` refuse a group's members, nested groups included, and
  a subtree's entries.
* `freeDSxCredentialAllowGroup` and `freeDSxCredentialAllowSubtree`, once either is set, admit only their members and
  entries.
* A deny wins over an allow.
* A group must be of a group class that keeps `memberOf` on its members, such as `groupOfNames`.

See [Credential Policy](Replication.md#credential-policy) for how a replica applies it.

## Directory Synchronization

Record directory changes and serve them to RFC 4533 sync consumers. See [Directory Synchronization](Replication.md) for
the full guide, including the storage and runner requirements and the required access-control grant.

------------------
#### setReplicationConfig

The replication role the server plays, and its identity within the topology. `ReplicationConfig::forProvider()` answers
content-sync requests, `ReplicationConfig::forReplica()` mirrors an upstream. Serving sync also needs storage that
supports journaling (all built-in storage does) and the privileged sync control granted through access control. See
[Directory Synchronization](Replication.md).

```php
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;

$options->setReplicationConfig(ReplicationConfig::forProvider(new NodeId('dc1')));
```

Either role needs a `NodeId`, the server's name in the topology. See
[Origin and Cookies](Replication.md#origin-and-cookies).

**Default**: no role.

------------------
#### pollInterval

A [`ReplicationSettings`](#initial-settings) value for the seconds between journal polls of a persisting sync. It bounds
how quickly a consumer sees a change, and how quickly the server notices a consumer that has gone away. Must be greater
than zero.

**Default**: `1.0` seconds.

------------------
#### requireConfidentiality

A [`ReplicationSettings`](#initial-settings) value for whether a sync, a password policy forward, a node's bind or a
write of a node's password is refused with `confidentialityRequired` over a connection that is not TLS, StartTLS or a
unix socket. It is separate from [AuthSettings:requireConfidentiality](#requireconfidentiality).

**Default**: `true`

------------------
#### setChangeJournalConfig

The change journal configuration, which takes an optional audit sink. The journal grows without limit until a
[retention](Replication.md#retention) is set.

Recording changes and serving them are separate. A journal configured on its own records every write without making the
server a sync provider, which is what you want for auditing alone. Sync requests are then refused with
`unwillingToPerform`. A provider records regardless, so it has a journal whether or not you configure one.

```php
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit\JsonLinesAuditSink;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\System\Files\AppendOnlyFile;

$options->setChangeJournalConfig(new ChangeJournalConfig(
    auditSink: new JsonLinesAuditSink(AppendOnlyFile::fromPath('/var/log/freedsx/changes.jsonl')),
));
```

The audit sink receives each change once it commits. Records can arrive out of order. Sort by `seq` when order matters.

**Default**: `null`, so nothing is recorded unless a journal or a provider role is configured.

## Read-Only Replica

Run the server as a read-only replica that mirrors a provider over RFC 4533. See
[Read-Only Replica](Replication.md#read-only-replica) for the full guide.

The `ConsumerConfig` is constructed with the provider's `ClientOptions` (servers, TLS, and the base DN to mirror: the
root or one of the declared naming contexts) and, optionally, a `ReplicationCheckpointInterface` where the sync cookie
is persisted. The checkpoint defaults to in-memory. Use `FileReplicationCheckpoint` in production so the replica resumes
across restarts. The setters below configure the rest.

Pass it as the replication role, which puts the server into read-only replica mode. Client writes are refused and a
background daemon keeps the local storage in step with the provider. A replica requires PDO storage. See
[Requirements](Replication.md#requirements).

```php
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
```

------------------
#### setBind

A `ConsumerConfig` setter for how the replica authenticates to the provider, as a `BindRequest` from `Operations::bind()`
(simple) or `Operations::bindSasl()` (SASL, such as SCRAM-SHA-256, or EXTERNAL for client-certificate auth). It must
bind as the node its id names: a simple bind of that node's DN, or a SASL bind the provider maps to it. The replica
refuses to start otherwise. A SCRAM-SHA-256 bind names the node's DN and needs the provider to offer the mechanism.

**Default**: none (required)

------------------
#### setUseStartTls

A `ConsumerConfig` setter for whether to issue StartTLS on the provider connection before binding. LDAPS is configured on
the primary `ClientOptions` instead.

**Default**: `false`

------------------
#### setReferWrites

A `ConsumerConfig` setter for whether a client write to the replica is referred to the provider (`true`) or rejected with
`unwillingToPerform` (`false`).

**Default**: `true`

------------------
#### setFilter

A `ConsumerConfig` setter for an optional filter restricting which entries are replicated.

**Default**: `null` (all in-scope entries).

------------------
#### setReconnectBackoff

A `ConsumerConfig` setter for the bounded exponential backoff applied between reconnect attempts to the provider.

**Default**: `new ReconnectBackoff()` (starts at 1s, doubling to a 30s ceiling).

------------------
#### forwardInterval

A [`ReplicationSettings`](#initial-settings) value for how long queued password-policy bind state waits before being
forwarded to the provider. Batching trades a slower global lockout against constant upstream chatter. Must be greater
than zero. A replica takes it from its provider.

**Default**: `5.0` seconds.

------------------
#### setIdleTimeout

A `ConsumerConfig` setter for how many seconds the replica waits to hear anything from the provider before it
reconnects. `0` waits forever. See [Monitoring a Replica](Replication.md#monitoring-a-replica).

**Default**: `60` seconds.

## Monitoring

Opt-in observability. See [Server Monitoring](Monitoring.md) for the full guide, the `cn=monitor` attributes, and the
push-exporter contract.

------------------
#### setMonitorEnabled

Whether to serve the server-generated `cn=monitor` entry. When off, the route is not registered.

**Default**: `false`

------------------
#### setMonitorSnapshotPath

PCNTL only. Path to the JSON file the parent publishes for `cn=monitor` to read. When unset, the parent creates a uniquely
named file in the system temp directory at startup and removes it on shutdown. A configured file that already exists must
belong to the server's user, or the server refuses to start.

**Default**: `null`

------------------
#### setMetricsRecorder

An out-of-band `MetricsRecorderInterface` sink (Prometheus, StatsD, logs) notified of every operation and connection
event. Independent of `cn=monitor`; either or both can be enabled.

**Default**: a no-op recorder

## SASL Options

------------------
#### saslMechanisms

An [`AuthSettings`](#initial-settings) value for the SASL mechanisms the server supports and advertises to clients via
the `supportedSaslMechanisms` RootDSE attribute.

```php
use FreeDSx\Ldap\Server\Config\SaslMechanism;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;

$auth = new AuthSettings(saslMechanisms: [
    SaslMechanism::Plain,
    SaslMechanism::ScramSha256,
]);

$initialSettings->setAuth($auth);
```

| Case                          | Mechanism        |
|-------------------------------|------------------|
| `SaslMechanism::External`     | `EXTERNAL`       |
| `SaslMechanism::Plain`        | `PLAIN`          |
| `SaslMechanism::CramMd5`      | `CRAM-MD5`       |
| `SaslMechanism::ScramSha1`    | `SCRAM-SHA-1`    |
| `SaslMechanism::ScramSha224`  | `SCRAM-SHA-224`  |
| `SaslMechanism::ScramSha256`  | `SCRAM-SHA-256`  |
| `SaslMechanism::ScramSha384`  | `SCRAM-SHA-384`  |
| `SaslMechanism::ScramSha512`  | `SCRAM-SHA-512`  |
| `SaslMechanism::ScramSha3512` | `SCRAM-SHA3-512` |

All mechanisms call `getSaslIdentity()` on `PasswordAuthenticatableInterface`. PLAIN accepts any hash scheme
supported by `PasswordStorageService`. Challenge mechanisms (CRAM-MD5, SCRAM-*) require a plaintext or recoverable
password since the digest is computed server-side, though SCRAM-SHA-256 also verifies a stored SCRAM-SHA-256 verifier.

DIGEST-MD5 is not offered, as RFC 6331 moved it to Historic. Use `SCRAM-SHA-256` instead.

All mechanisms are handled through `PasswordAuthenticatableInterface` — no separate handler interface is required.
Configure authentication via `setPasswordAuthenticator()` or by implementing `PasswordAuthenticatableInterface`
on your backend. See [Authentication](General-Usage.md#authentication) for details.

> [!NOTE]
> The `PLAIN` mechanism transmits credentials in cleartext. It should only be enabled when the connection is
> protected by TLS (via StartTLS or `setUseSsl`).

> [!NOTE]
> The `EXTERNAL` mechanism authenticates from the verified TLS client certificate rather than `getSaslIdentity()`.
> It is only offered when [setClientCertificates](#setclientcertificates) is `Optional` or `Required`, and the bind is
> rejected on a connection without TLS or a certificate. By default, the certificate subject is the DN of the entry it logs
> in to. [certificateMapping](#certificatemapping) finds the entry by another name in the certificate.

See [SASL Authentication](General-Usage.md#sasl-authentication) for full usage details.

**Default**: `[SaslMechanism::External]`

------------------
#### requireCertificateFingerprint

Requires an entry to hold the fingerprint of a client certificate before that certificate can log in to it. This only
matters for an entry that holds no fingerprints:

- `true`: it refuses every certificate.
- `false`: it accepts any trusted certificate that names it.

An entry that holds fingerprints only ever accepts those certificates.

Print the fingerprint of a certificate with:

```bash
openssl x509 -in client.crt -noout -fingerprint -sha256
```

Then add the part after the `=` to the entry. Only an administrator can by default:

```ldif
dn: cn=alice,dc=example,dc=com
changetype: modify
add: freeDSxCertificateFingerprint
freeDSxCertificateFingerprint: 5B:0E:...:9C
-
```

An entry can hold several. To replace a certificate, add the new fingerprint first and delete the old one last.

**Default**: `true`

------------------
#### certificateMapping

Which name in a client certificate is matched to which attribute to find the entry it logs in to. For example, this
logs a certificate in to the entry whose `mail` is the email address in the certificate:

```ldif
dn: cn=auth,cn=shared
changetype: modify
replace: freeDSxAuthCertificateMapping
freeDSxAuthCertificateMapping: email=mail
-
```

| Name                | What it is in the certificate                  |
|---------------------|------------------------------------------------|
| `commonName`        | The `CN` of the subject                        |
| `userId`            | The `UID` of the subject                       |
| `email`             | An email address in the alternative names      |
| `userPrincipalName` | A user principal name in the alternative names |
| `dnsName`           | A DNS name in the alternative names            |

- When no entry matches, the certificate is refused.
- When several match, it logs in to the one that holds its [fingerprint](#requirecertificatefingerprint).
- Entries in `cn=config` and `cn=shared` never match.

The attribute must be in the schema, have an equality matching rule and not be
[confidential](Access-Control.md#confidential-attributes). Any other is refused with `constraintViolation`.

> [!WARNING]
> When [requireCertificateFingerprint](#requirecertificatefingerprint) is `false`, be careful who can write the
> attribute. Changing it can let a different certificate log in to the entry.

**Default**: `null` (the certificate subject is the DN of the entry)

------------------
#### setExternalCredentialMapper

Customizes how a verified TLS client certificate is mapped to an identity for the `EXTERNAL` mechanism, in place of
[certificateMapping](#certificatemapping). The mapper returns an `AuthzId` (a `dn:`/`u:` identity) that is resolved
through the identity resolver chain, or `null` to reject the certificate.

Provide one to rewrite the DN or to check the issuer:

```php
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Rdn;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\CertificateNames;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\ExternalCredentialMapperInterface;
use FreeDSx\Ldap\Server\Config\Stored\CertificateName;
use FreeDSx\Socket\Tls\Certificate;

$mapper = new class implements ExternalCredentialMapperInterface {
    public function map(Certificate $certificate): ?AuthzId
    {
        $names = CertificateNames::of($certificate);
        $userIds = $names->getValues(CertificateName::UserId);

        // Only accept certificates for people from the CA that issues them.
        if ($names->getIssuer()->toString() !== 'cn=People CA' || count($userIds) !== 1) {
            return null;
        }

        return AuthzId::fromDn(new Dn('uid=' . Rdn::escape($userIds[0]) . ',ou=people,dc=example,dc=com'));
    }
};

$options->setExternalCredentialMapper($mapper);
```

A client may also send an authorization identity (`dn:`/`u:`) in the EXTERNAL credentials to act as a different
identity. This is only allowed when the certificate identity holds the proxied-authorization grant (RFC 4370).

**Default**: `null` ([certificateMapping](#certificatemapping) decides)
