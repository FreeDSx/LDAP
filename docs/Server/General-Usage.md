General LDAP Server Usage
===================

* [Quick Start Scenarios](#quick-start-scenarios)
  * [Seeded SQLite Server](#seeded-sqlite-server)
  * [Custom Bind Names](#custom-bind-names)
  * [Challenge SASL with a Custom Authenticator](#challenge-sasl-with-a-custom-authenticator)
* [Running the Server](#running-the-server)
* [Reloading Configuration on SIGHUP](#reloading-configuration-on-sighup)
* [Creating a Proxy Server](#creating-a-proxy-server)
* [Providing a Backend](#providing-a-backend)
  * [Built-In Storage Implementations](#built-in-storage-implementations)
    * [InMemoryStorage](#inmemorystorage)
    * [SQLite](#sqlite)
    * [MySQL](#mysql)
  * [Tuning a PDO config](#tuning-a-pdo-config)
    * [PdoConfig:setDsn](#setdsn)
    * [PdoConfig:setUsername](#setusername)
    * [PdoConfig:setPassword](#setpassword)
    * [PdoConfig:setPdoOptions](#setpdooptions)
    * [PdoConfig:setSerializeSwooleWrites](#setserializeswoolewrites)
    * [PdoConfig:setInitializeSchema](#setinitializeschema)
    * [PdoConfig:setSubstringIndexMode](#setsubstringindexmode)
    * [PdoConfig:setSqliteHeapLimit](#setsqliteheaplimit)
    * [PdoConfig:setSqliteBusyTimeout](#setsqlitebusytimeout)
    * [PdoConfig:setSqliteMmapSize](#setsqlitemmapsize)
    * [PdoConfig:setSqliteDurableCommits](#setsqlitedurablecommits)
    * [PdoConfig:setMysqlReadTimeout](#setmysqlreadtimeout)
* [LDIF Data](#ldif-data)
  * [Seeding Initial Entries](#seeding-initial-entries)
  * [Replaying LDIF Changelogs](#replaying-ldif-changelogs)
  * [Dumping the Directory](#dumping-the-directory)
  * [Inspecting Parsed LDIF](#inspecting-parsed-ldif)
* [Authentication](#authentication)
  * [Default Authentication](#default-authentication)
  * [Custom Bind Name Resolution](#custom-bind-name-resolution)
  * [Custom Authenticator](#custom-authenticator)
* [Handling the RootDSE](#handling-the-rootdse)
* [StartTLS SSL Certificate Support](#starttls-ssl-certificate-support)
* [SASL Authentication](#sasl-authentication)
  * [PLAIN Mechanism](#plain-mechanism)
  * [Challenge-Based Mechanisms (CRAM-MD5 and SCRAM)](#challenge-based-mechanisms-cram-md5-and-scram)
  * [Identity Resolution for SASL](#identity-resolution-for-sasl)
* [Password Modify Extended Operation](#password-modify-extended-operation)

The LdapServer class runs an LDAP server process that accepts client requests and sends back responses. It defaults to
using a forking method (PCNTL) for handling client connections, which is not available on Windows. Use the
[Fiber runner](Configuration.md#choosing-a-runner) there.

> **⚠️ Runners and the JIT**
>
> Under the PCNTL runner with high server load, PHP's JIT has been observed to cause instability in forked workers
> (tracing JIT crashing, function JIT failing to serve). This appears related to current upstream JIT instability rather
> than a FreeDSx issue. If you hit it, try running with `opcache.jit=off`.
>
> Under the Swoole runner, `opcache.jit=function` can make a wait in your own code (such as `usleep()`) block every client
> of that process. Running with `opcache.jit=off` avoids it.

Entries are persisted by the storage config on the `DatabaseConfig` you pass to `ServerOptions`, chosen from the
built-in SQLite, MySQL, and in-memory implementations. Authentication is a separate, independently configurable concern.
See [Providing a Backend](#providing-a-backend) and [Authentication](#authentication) for details.

## Quick Start Scenarios

### Seeded SQLite Server

The simplest useful setup. A SQLite file holds the directory, so it survives restarts and works under the default
forking runner. Seeding refuses an entry that already exists, so running this again fails unless you set
`setSkipExisting(true)`, which leaves the entries already there untouched.

The built-in `PasswordAuthenticator` handles bind authentication automatically — it reads the `userPassword` attribute
from entries and verifies credentials against it. Supported hash schemes: `{SSHA}`, `{BCRYPT}`, `{ARGON2}`, `{SHA}`,
`{MD5}`, `{SMD5}`, `{CRYPT}`, and plaintext. A value with any other `{SCHEME}` prefix never verifies.

```php
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\StringLdifLoader;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\ServerOptions;

$passwordHash = '{SHA}' . base64_encode(sha1('secret', true));

$server = new LdapServer(new ServerOptions(DatabaseConfig::forSqlite(
    '/var/lib/myapp/ldap.sqlite',
    ['dc=example,dc=com'],
)));

$server->seed(new StringLdifLoader(<<<LDIF
    dn: dc=example,dc=com
    objectClass: domain
    dc: example

    dn: cn=admin,dc=example,dc=com
    objectClass: person
    cn: admin
    sn: admin
    userPassword: {$passwordHash}
    LDIF));

$server->run();
```

Clients bind as `cn=admin,dc=example,dc=com` with password `secret`. No further configuration needed.

For a transient server that should leave nothing behind, swap in `DatabaseConfig::inMemory()` and a runner that supports
it, and seed it the same way. See [InMemoryStorage](#inmemorystorage).

---

### Custom Bind Names

Clients bind with a bare username (`alice`) instead of a full DN. The built-in identity resolver already handles this.
If the bind name is not a valid DN, it falls back to searching for an entry where the `uid` attribute matches.

```php
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\ServerOptions;

$options = new ServerOptions(DatabaseConfig::forSqlite(
    '/var/lib/myapp/ldap.sqlite',
    ['dc=example,dc=com'],
));

$server = new LdapServer($options);
$server->run();
```

To use a different attribute (e.g. `mail`) or restrict the search base, configure `setIdentityResolver()` via
[configuration](Configuration.md#setidentityresolver).

---

### Challenge SASL with a Custom Authenticator

For full control over credential storage, such as delegating to an external user store or database, implement
`PasswordAuthenticatableInterface` directly. This single interface covers all bind types:

- `authenticate()` is called for simple binds
- `getSaslIdentity()` is called for all SASL mechanisms (PLAIN, CRAM-MD5, SCRAM-*)

```php
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Backend\Auth\SaslIdentity;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Sasl\Mechanism\MechanismName;
use SensitiveParameter;

class MyAuthenticator implements PasswordAuthenticatableInterface
{
    public function authenticate(
        string $name,
        #[SensitiveParameter]
        string $password,
    ): AuthenticatedTokenInterface {
        // Verify against your user store — any hashing scheme works here.
    }

    public function getSaslIdentity(
        string $username,
        MechanismName $mechanism,
    ): ?SaslIdentity {
        // Challenge SASL requires a plaintext (or recoverable) password.
        // Passwords stored with one-way hashing (bcrypt, argon2) cannot be used here.
        $password = $this->lookupPlaintextPassword($username);
        $dn = $this->lookupDn($username);

        return $password !== null && $dn !== null
            ? new SaslIdentity([$password], $dn)
            : null;
    }
}

$options = (new ServerOptions(DatabaseConfig::forSqlite(
    '/var/lib/myapp/ldap.sqlite',
    ['dc=example,dc=com'],
)))
    ->setPasswordAuthenticator(new MyAuthenticator());

$server = new LdapServer($options);
$server->run();
```

The backend handles directory data (search, writes). The authenticator handles credentials. Neither needs to know
about the other.

---

## Running The Server

Construct the server with a database config and call `run()`.

```php
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\ServerOptions;

$server = new LdapServer(new ServerOptions(DatabaseConfig::forSqlite(
    '/var/lib/myapp/ldap.sqlite',
    ['dc=example,dc=com'],
)));
$server->run();
```

## Reloading Configuration on SIGHUP

A running server can reload its configuration on a `SIGHUP` signal without dropping connections. New connections
accepted after the reload use the updated configuration. Connections already open switch to the reloaded access control
rules immediately, so a revoked grant stops working everywhere. Every other setting applies only to new connections.
Only an [added schema](Schema.md#adding-a-schema) closes the open connections. This works on every runner. See
[Signals](Configuration.md#signals) for what it needs.

By default `SIGHUP` re-reads only the
[settings stored in the directory](Configuration.md#directory-stored-configuration). To reload the rest, register a
reloader via `ServerOptions::setConfigReloader()`. The reloader is invoked on each `SIGHUP` and returns the
`ServerOptions` the server should adopt going forward; a setting stored in the directory takes the place of what the
reloader sets for it:

```php
use FreeDSx\Ldap\Server\Configuration\ConfigReloaderInterface;
use FreeDSx\Ldap\ServerOptions;

final class FileConfigReloader implements ConfigReloaderInterface
{
    public function __construct(private readonly string $configFile)
    {
    }

    public function reload(ServerOptions $current): ServerOptions
    {
        $config = json_decode((string) file_get_contents($this->configFile), true);

        // Clone the current options so the backend and other wiring carry forward,
        // then apply just the settings your config file controls.
        $options = clone $current;
        $options->setDseAltServer($config['alt_server'] ?? $current->getDseAltServer());

        return $options;
    }
}
```

```php
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\ServerOptions;

$options = (new ServerOptions($databaseConfig))
    ->setConfigReloader(new FileConfigReloader('/etc/myapp/ldap.json'));

$server = new LdapServer($options);
$server->run();
```

Trigger a reload by sending a signal to the server process, e.g. `kill -HUP <pid>`. A change the manager makes to a
[setting stored in the directory](Configuration.md#directory-stored-configuration) triggers the same reload, reloader
included.

**Cloning the current options** (`clone $current`) is the simplest way to write a reloader. It preserves the backend
and everything else already configured while you change only the settings you care about. Returning a brand-new
`ServerOptions` would drop that wiring. The clone gets configuration sections of its own: changing one of them leaves
the running options untouched until the reload succeeds.

**What reloads.** Anything resolved per connection:

* **Authorization:** access control rules and privileged controls
* **Schema and validation:** schema and validation mode. A change to how stored values are indexed still needs a
  [reindex](Database-Schema.md#rebuilding-the-indexes)
* **Limits and logging:** search and entry limits, logger, and event-log policy
* **Session and capabilities:** SASL mechanisms, RootDSE settings, and the authentication settings read from the
  directory (see [Stored Auth Settings](Configuration.md#stored-auth-settings))
* **Passwords:** the password settings read from the directory (see
  [Stored Password Settings](Configuration.md#stored-password-settings))

**What does not reload.** These keep the values the server started with:

* Bind IP, port, transport, unix socket path, and the runner
* The naming contexts, the replication role, the client certificate mode and its CA file and, with in-memory storage, the
  linked, back-link and bind name attributes; a reload that changes any of them is refused
* The other TLS settings
* A replica's consumer settings

A certificate file replaced at the same path is used for new connections without a reload.

**On failure:** if the reloader throws, the error is logged and the server keeps its current configuration. The bad
reload is discarded rather than taking the server down. A reloaded configuration the server would refuse to start with
is refused the same way. A change to the [stored administrators](Configuration.md#stored-access-settings) still applies.

## Creating a Proxy Server

The server can act as a transparent proxy to an upstream LDAP server via a dedicated `LdapProxyServer`.

> [!NOTE]
> Each client connection gets its own upstream connection. Requests (with their controls) are relayed upstream and
> the responses (with their controls) relayed back. So the upstream is the authority. See
> [Choosing a runner](Configuration.md#choosing-a-runner) for the runners it works on.

```php
use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\LdapProxyServer;
use FreeDSx\Ldap\ProxyOptions;
use FreeDSx\Ldap\ProxyServerOptions;
use FreeDSx\Ldap\Server\Config\NetworkConfig;

// The proxy's own listener: port/transport + downstream TLS cert.
$serverOptions = new ProxyServerOptions(
    (new NetworkConfig())
        ->setPort(3389)
        ->setSslCert('/path/to/cert.pem')
        ->setSslCertKey('/path/to/key.pem'),
);

// The upstream connection: servers + TLS live on the ClientOptions.
$clientOptions = (new ClientOptions())
    ->setServers(['ldap.example.com'])
    // Upstream TLS: LDAPS here, or useStartTls: true for StartTLS.
    ->setUseSsl(true);

$server = new LdapProxyServer(new ProxyOptions(
    serverOptions: $serverOptions,
    clientOptions: $clientOptions,
));
$server->run();
```

TLS terminates at each hop: configure the **upstream** hop on the `ClientOptions` (LDAPS via `setUseSsl`,
or `ProxyOptions` `useStartTls: true`), and the **downstream** hop on the `ProxyServerOptions` network config
(LDAPS, or a client StartTLS upgrade using the configured server cert).

A proxy stores no settings, so `ProxyServerOptions` takes its auth settings directly: `setRequireAuthentication`,
`setAllowAnonymous` and `setRequireConfidentiality`. Each works as the server's
[setting of that name](Configuration.md#requireauthentication) does. The last can refuse proxied binds that would
otherwise carry a password to the proxy in the clear.

`ProxyOptions` accepts `setRequireUpstreamConfidentiality`, which refuses to start the proxy unless the upstream hop
uses LDAPS or StartTLS.

**Limitations:**
- Only simple and anonymous binds are proxied; SASL is not.
- Every request is forwarded to the single configured upstream.
- A search that stays open for changes is not proxied: a persistent (refreshAndPersist) content synchronization, a
  persistent search or a change notification. refreshOnly polls are proxied.
- On the Swoole runner, an identity's request budget share follows the identity the upstream reports through WhoAmI.
  An upstream that reports none keys the share by the DN as bound.

## Providing a Backend

Storage is set by the `DatabaseConfig` given to `ServerOptions`: `DatabaseConfig::forSqlite()`, `forMysql()` or
`inMemory()`, or `new DatabaseConfig()` with a tuned storage config. Each also takes the naming contexts the database
holds.

```php
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\ServerOptions;

$server = new LdapServer(new ServerOptions(DatabaseConfig::forSqlite(
    '/var/lib/myapp/ldap.sqlite',
    ['dc=example,dc=com'],
)));
$server->run();
```

A forking runner needs storage that every process can see. Pairing it with in-memory storage is refused at startup.

All client LDAP operations (search, add, delete, modify, rename, compare) are routed to the backend.
Paging is handled automatically: the connection keeps where each unfinished paged search stopped and resumes it from
there on the next page request.

> [!NOTE]
> With the server side sort control, writes between pages can drop, repeat or misplace an entry. RFC 2696 §3
> promises no snapshot. Unsorted paging is unaffected.

Authentication is a separate concern handled by `PasswordAuthenticatableInterface`. See [Authentication](#authentication).

### Built-In Storage Implementations

Three storage backends are included, each selected with a `DatabaseConfig` factory:

- **SQLite** (`DatabaseConfig::forSqlite()`): recommended for most deployments. It is the most optimized backend and gives durable persistence with concurrent access.
- **MySQL** (`DatabaseConfig::forMysql()`): durable persistence backed by a shared MySQL/MariaDB server.
- **InMemoryStorage** (`DatabaseConfig::inMemory()`): non-persistent, for transient servers. Not every [runner](Configuration.md#choosing-a-runner) supports it.

#### InMemoryStorage

An in-memory, array-backed storage implementation. Entries live in the process that holds them, so it requires a
runner where all connections share one process and every client sees the same reads and writes.

The forking runner gives each connection its own copy of the store at fork time, so writes made on one connection would
be invisible to the rest and lost when it closes. That pairing is refused at startup. Use `DatabaseConfig::forSqlite()`
or `forMysql()` under the forking runner.

It starts empty and is seeded like any other storage, here with `seedEntries()` for entries built in code.

```php
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\ServerOptions;

$passwordHash = '{SHA}' . base64_encode(sha1('secret', true));

$server = new LdapServer(
    (new ServerOptions(DatabaseConfig::inMemory(['dc=example,dc=com'])))->setRunnerConfig(RunnerConfig::forSwoole()),
);

$server->seedEntries([
    Entry::fromArray('dc=example,dc=com', [
        'objectClass' => 'domain',
        'dc' => 'example',
    ]),
    Entry::fromArray('cn=admin,dc=example,dc=com', [
        'objectClass' => 'person',
        'cn' => 'admin',
        'sn' => 'admin',
        'userPassword' => $passwordHash,
    ]),
]);

$server->run();
```

Searches scan every entry in scope, except an equality on a back-link such as `memberOf` or on the bind-name attribute
(`uid` by default), which reads only the entries holding the value.

#### SQLite

A SQLite-backed `PdoStorage` that persists the directory in a SQLite database file via PDO. Suitable for
use cases that need durable persistence across restarts with support for concurrent access:

- **PCNTL**: a single shared PDO connection is inherited by all forked child processes. SQLite WAL mode handles concurrent access at the OS level.
- **Swoole**: each coroutine gets its own PDO connection to avoid blocking (swoole must be compiled with `--enable-swoole-sqlite` for this to fully work).
- **Fiber**: each request gets a PDO connection of its own. Writes and long searches run in [other processes](Configuration.md#setmaxqueryworkers), which needs PHP's `proc_open()`.

Pass a `DatabaseConfig::forSqlite()` to `ServerOptions`. The container builds the storage to match the configured
runner, using WAL journal mode:

```php
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\ServerOptions;

$server = new LdapServer(new ServerOptions(DatabaseConfig::forSqlite(
    '/var/lib/myapp/ldap.sqlite',
    ['dc=example,dc=com'],
)));
$server->run();
```

Use `:memory:` as the path to run a non-persistent, in-process SQLite database (useful for testing):

```php
$server = new LdapServer(new ServerOptions(DatabaseConfig::forSqlite(
    ':memory:',
    ['dc=example,dc=com'],
)));
```

#### MySQL

A MySQL/MariaDB-backed `PdoStorage`. Requires MySQL 8.0+ or MariaDB 10.6+.

Pass a `DatabaseConfig::forMysql()` to `ServerOptions`. The container builds the storage to match the configured runner.

The Fiber runner starts [processes that run the queries](Configuration.md#setmaxqueryworkers), which needs PHP's
`proc_open()`.

```php
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\ServerOptions;

$server = new LdapServer(new ServerOptions(DatabaseConfig::forMysql(
    'mysql:host=localhost;dbname=ldap',
    'user',
    'secret',
    ['dc=example,dc=com'],
)));
$server->run();
```

The DSN follows the standard PDO MySQL format. The character set is automatically configured to `utf8mb4`
and the time zone to UTC on each connection.

#### Tuning a PDO config

`DatabaseConfig::forSqlite($path, $contexts)` is the same as
`new DatabaseConfig(PdoConfig::forSqlite($path), $contexts)`, and likewise for `forMysql()`. To tune it, override the
driver defaults on a `PdoConfig` with the setters below and pass it to the `DatabaseConfig` constructor. Every
connection also turns on foreign keys and, where the file system supports it, write-ahead logging on SQLite, and strict
mode on MySQL, which no setting changes.

```php
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;

$databaseConfig = new DatabaseConfig(
    PdoConfig::forMysql(
        'mysql:host=localhost;dbname=ldap',
        'user',
        'secret',
    )->setSerializeSwooleWrites(true),
    ['dc=example,dc=com'],
);
```

##### setDsn

The PDO connection string. `forSqlite()` builds it as `sqlite:` followed by the path you give it, and `forMysql()`
takes it verbatim. Set it to repoint an existing config at a different database.

**Default**: derived from the factory method used.

##### setUsername

The connection user. SQLite has no authentication, so `forSqlite()` leaves it unset.

**Default**: `null` for SQLite, the `forMysql()` argument for MySQL.

##### setPassword

The connection password, unset for SQLite for the same reason as the username.

**Default**: `null` for SQLite, the `forMysql()` argument for MySQL.

##### setPdoOptions

The options array handed to the PDO constructor, keyed by the `PDO::ATTR_*` constants. It replaces the driver defaults
outright rather than merging, so carry over any you still want.

**Default**: `[PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]` for SQLite. MySQL adds
`PDO::ATTR_EMULATE_PREPARES => false`.

##### setSerializeSwooleWrites

Whether concurrent writes funnel through a single connection while reads stay on their own. Honoured only under the
Swoole runner, as the forking runner already writes on one inherited connection.

SQLite allows one writer at a time, so serializing turns lock contention between coroutines into an ordered queue.
MySQL handles concurrent writers itself, so serializing it only costs throughput.

**Default**: `true` for SQLite, `false` for MySQL.

##### setInitializeSchema

Whether the storage issues its DDL once at startup. Turn it off to manage the tables yourself, covered in
[Database Schema](Database-Schema.md).

**Default**: `true`.

##### setSubstringIndexMode

Which index narrows substring filters such as `(cn=*smith*)`, maintained by the storage alongside the entries.

| Mode | Behavior |
| --- | --- |
| `SubstringIndexMode::Auto` | The index the database records. A new database gets FTS5 on SQLite where the build provides it, trigram everywhere else. |
| `SubstringIndexMode::Fts5` | The SQLite FTS5 trigram table. Refused on MySQL and on a SQLite build without the trigram tokenizer. |
| `SubstringIndexMode::Trigram` | The portable trigram table, supported by every driver. |
| `SubstringIndexMode::None` | No index. Substring filters scan instead. |

```php
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;

$databaseConfig = new DatabaseConfig(
    PdoConfig::forSqlite('/var/lib/myapp/ldap.sqlite')
        ->setSubstringIndexMode(SubstringIndexMode::None),
    ['dc=example,dc=com'],
);
```

The index adds write cost and disk, so turn it off for a directory that never runs substring filters. The database
records the index it uses, and a start configured with a different mode is refused. Switch to another mode by running
`reindex()` with it configured (see [Changing the Substring Index](Database-Schema.md#changing-the-substring-index)).

The trigram index only covers values up to 255 characters. An entry with a longer one is searched directly for
that attribute, so filters on it slow down as more entries carry such a value.

**Default**: `SubstringIndexMode::Auto`.

##### setSqliteHeapLimit

The most native memory, in bytes, SQLite may hold in each server process, including each
[query worker](Configuration.md#setmaxqueryworkers). Every connection in the process shares it, and PHP's `memory_limit`
does not count it. An operation that needs more than SQLite has left is answered `busy`, and the next one runs normally.
Seeding, dumping and reindexing run under the same limit.

Each connection a process holds needs its page cache plus about 1.25 MiB, a little over 3 MiB with the default cache
size. Size the limit for the most connections one process serves at once.

SQLite only ever lowers the limit within a process. A lower limit already in place is kept, and raising it needs a
restart. Pages the database maps into memory are not counted.

A limit below what one connection needs logs a [`sqlite_heap_limit`](Configuration.md#concurrency-limits) warning at
startup. A limit needs SQLite 3.31 or later built with memory counting; the server refuses to start without them.

```php
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;

$databaseConfig = new DatabaseConfig(
    PdoConfig::forSqlite('/var/lib/myapp/ldap.sqlite')
        ->setSqliteHeapLimit(64 * 1024 * 1024),
    ['dc=example,dc=com'],
);
```

**Default**: `null`, leaving the process as it is. SQLite only.

##### setSqliteBusyTimeout

How long, in milliseconds, a connection waits for another to release a lock before it gives up. `0` gives up at once.

**Default**: `5000`. SQLite only.

##### setSqliteMmapSize

At most how many bytes of the database file each connection maps into memory. PHP's `memory_limit` and the heap limit
do not count mapped pages. `0` turns mapping off.

**Default**: `268435456` (256 MiB). SQLite only.

##### setSqliteDurableCommits

Whether every commit is flushed to disk before the write is answered. Turning it off speeds up writes, but the last
few can then be lost to a power loss or an operating system crash; a crash of the server process alone loses nothing.

**Default**: `true`. SQLite only.

##### setMysqlReadTimeout

How long, in seconds, a connection waits for the database to answer a statement before it gives up. The request is
answered `unavailable`, and the next one uses a new connection. The minimum is `3`, and `null` leaves the limit to PHP's
`mysqlnd.net_read_timeout`.

A write waits about 10 seconds for a lock that another connection holds, or two seconds less than the read timeout when
that is shorter. It is then answered `busy`.

**Default**: `15`. MySQL only.

## LDIF Data

`seed()`, `applyChanges()`, and `dump()` all stream. LDIF input is always taken through `LdifLoaderInterface`
such as `FileLdifLoader` for a path, `StringLdifLoader` for an in-memory string, or your own implementation for any
other source (database, remote URL, gzip stream, etc.). LDIF output uses the parallel `LdifOutputInterface` such as 
`FileLdifOutput` and `StringLdifOutput`.

With SQLite or MySQL storage under the Swoole runner (`setRunnerConfig(RunnerConfig::forSwoole())`), call `seed()`,
`seedEntries()`, `applyChanges()`, `dump()` and `reindex()` inside `Swoole\Coroutine\run()`: that storage only works
inside a coroutine.

### Seeding Initial Entries

`LdapServer::seed()` bulk-imports RFC 2849 LDIF content records into the storage configured on the `DatabaseConfig`
in one atomic transaction. Each entry runs through the same add operation a client write uses, minus the ACL, message
controls and event auditing that need a connection. Use it to populate a persistent storage backend before
`$server->run()`.

```php
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\FileLdifLoader;
use FreeDSx\Ldap\Server\Backend\Storage\Import\SeedOptions;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\ServerOptions;

$server = new LdapServer(
    new ServerOptions(DatabaseConfig::forSqlite(
        '/var/lib/myapp/ldap.sqlite',
        ['dc=example,dc=com'],
    )),
);
$server->seed(
    new FileLdifLoader('/etc/myapp/initial-data.ldif'),
    new SeedOptions(new Dn('cn=admin,dc=example,dc=com')),
);

$server->run();
```

The optional second argument is a `SeedOptions`:

| Setter | Effect |
|---|---|
| `setCreatorDn()` | Stamped as `creatorsName`/`modifiersName` on entries carrying neither. Defaults to the empty DN. |
| `setIgnoreValidation()` | Waives the schema rules `Lenient` validation waives, for this load. See [Validation Mode](Schema.md#validation-mode). |
| `setSkipExisting()` | Leaves an entry already at its DN untouched, which is otherwise refused with `entryAlreadyExists`. |
| `setUrlResolver()` | Enables RFC 2849 URL values. `FileUrlResolver` reads any file the server process can read. Use it only for trusted LDIF. |
| `setIgnoreStoredSettings()` | Seeds under the [initial settings](Configuration.md#initial-settings) instead of the [settings stored in the directory](Configuration.md#directory-stored-configuration), for when a stored value cannot be read. |

Seeding never overwrites an existing entry. To change one, modify it, or delete it and seed it again. Each skipped entry
is logged, with a record of the counts once the import commits.

Supplied operational attributes such as `entryUUID` are kept, as the
[Relax Rules control](Schema.md#validation-mode) allows a client's Add. Attributes the server derives, such as
`hasSubordinates` or a back-link like `memberOf`, are refused with `constraintViolation` even when validation is ignored.

`seed()` accepts only content records (entries without `changetype:`) and requires depth-first input (parents first,
then children entries). LDIF produced by `dump()` is already in this order. Every entry must fall within a naming
context declared on the [DatabaseConfig](Configuration.md#setnamingcontexts); one outside them all is refused.

### Replaying LDIF Changelogs

`LdapServer::applyChanges()` replays an LDIF changelog through the live write path. Use it for applying diffs, migrations,
or administrative changes after the initial directory is populated.

Each record runs through the same request validation, auditing and control handling a client request gets, so a replayed
record and the same operation sent by a client behave alike. A record may carry the controls RFC 2849 allows:

```ldif
dn: ou=staff,dc=example,dc=com
control: 1.2.840.113556.1.4.805 true
changetype: delete
```

Replay applies the subtree delete, relax rules, and assertion controls. Anything else is ignored when it is not critical
and refused when it is, since there is no client connection to answer with a response control.

```ldif
version: 1

dn: cn=alice,dc=example,dc=com
changetype: modify
replace: sn
sn: Anderson
-

dn: cn=bob,dc=example,dc=com
changetype: delete

dn: cn=carol,dc=example,dc=com
changetype: modrdn
newrdn: cn=carolyn
deleteoldrdn: 1
```

```php
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\FileLdifLoader;
use FreeDSx\Ldap\ServerOptions;

$server = new LdapServer(new ServerOptions($databaseConfig));
$server->seed(new FileLdifLoader('/etc/myapp/initial-data.ldif'))
    ->applyChanges(new FileLdifLoader('/etc/myapp/changes-today.ldif'))
    ->run();
```

Where `seed()` takes content records in one transaction, `applyChanges()` replays change records one at a time through
the full request pipeline. Supported changetypes: `add`, `delete`, `modify` (`add:`/`delete:`/`replace:` mod-specs), and
`modrdn`/`moddn` (rename or move; supports optional `newsuperior:` for moving across subtrees).

Replayed changes are made as `cn=system`, a name with no entry behind it. An added entry carries it as `creatorsName`
and `modifiersName`, and a modified one as `modifiersName`. `seed()` stamps its creator DN instead.

The optional second argument is a `ReplayOptions`:

| Setter | Effect |
|---|---|
| `setUrlResolver()` | Enables RFC 2849 URL values, as for `seed()`. |
| `setIgnoreStoredSettings()` | Replays under the [initial settings](Configuration.md#initial-settings) instead of the [settings stored in the directory](Configuration.md#directory-stored-configuration). Use it to repair a stored value the server cannot read. |

### Dumping the Directory

`LdapServer::dump()` streams the configured storage backend's entries to an LDIF output as RFC 2849 content records.
Operational attributes (`entryUUID`, `createTimestamp`, etc.) are preserved. So `dump()` then `seed()` restores the
entries exactly as they were, since seeding keeps the ones its source supplies rather than stamping new. A dump with no
base DN leaves out [`cn=config` and `cn=shared`](Configuration.md#directory-stored-configuration). The server rebuilds
them from its configuration when it starts. Anything added, changed or deleted in them must be redone after a restore,
before the server takes clients. Add a password policy before seeding any user assigned it.

> [!NOTE]
> Running dump on a directory that is not being written to produces the best results. A move during the dump can
> skip or repeat part of a subtree.

```php
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Output\FileLdifOutput;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\ServerOptions;

$server = new LdapServer(
    new ServerOptions(DatabaseConfig::forSqlite(
        '/var/lib/myapp/ldap.sqlite',
        ['dc=example,dc=com'],
    )),
);
$server->dump(new FileLdifOutput('/var/backups/ldap-snapshot.ldif'));
```

For in-memory use (logging, tests, piping over the network) use `StringLdifOutput`, which collects the chunks and is
both `Stringable` and exposes `getLdif()`:

```php
use FreeDSx\Ldap\Ldif\Output\StringLdifOutput;

$output = new StringLdifOutput();
$server->dump($output);

echo $output; // or $output->getLdif()
```

Use `DumpOptions` to filter the dump by any filter you want. Useful for partial backups or extracting a single OU:

```php
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Export\DumpOptions;

$options = (new DumpOptions())
    ->setBaseDn(new Dn('ou=people,dc=example,dc=com'))
    ->setFilter(Filters::equal('objectClass', 'inetOrgPerson'));

$server->dump(
    new FileLdifOutput('/tmp/people.ldif'),
    $options,
);
```

### Inspecting Parsed LDIF

For one-off tooling that needs to inspect a parsed LDIF before applying it (counting records, filtering by changetype,
etc) `LdifChanges` is a buffered collection with type filters:

```php
use FreeDSx\Ldap\Ldif\LdifChanges;
use FreeDSx\Ldap\Ldif\Loader\FileLdifLoader;

$changes = LdifChanges::fromLoader(new FileLdifLoader('/path/to/changes.ldif'));

foreach ($changes->entries() as $entry) {
    // each AddRequest's Entry
}

$changes->count();     // total changes
$changes->adds();      // AddRequest[]
$changes->modifies();  // ModifyRequest[]
$changes->deletes();   // DeleteRequest[]
$changes->modifyDNs(); // ModifyDnRequest[]
```

`LdifChanges::fromString($ldif)` is the same flow for an in-memory string. The collection materializes every request,
so prefer the streaming `seed()`/`applyChanges()`/`dump()` methods normal data paths; `LdifChanges` is best suited to
small change sets.

## Authentication

The `PasswordAuthenticatableInterface` covers all bind types through two methods:

```php
interface PasswordAuthenticatableInterface
{
    // Called for simple binds.
    public function authenticate(
        string $name,
        string $password,
    ): AuthenticatedTokenInterface;

    // Called for all SASL mechanisms (PLAIN, CRAM-MD5, SCRAM-*).
    // Return a SaslIdentity with the stored passwords and resolved DN, or null to reject.
    public function getSaslIdentity(
        string $username,
        MechanismName $mechanism,
    ): ?SaslIdentity;
}
```

### Default Authentication

When no explicit authenticator is registered, we build a `PasswordAuthenticator` automatically. It
resolves the bind name to an entry via the backend's `get()` method (or a custom resolver — see below), then verifies
the supplied password against the `userPassword` attribute. Supported schemes: `{SSHA}`, `{BCRYPT}`, `{ARGON2}`,
`{SHA}`, `{MD5}`, `{SMD5}`, `{CRYPT}`, and plaintext. A value with any other `{SCHEME}` prefix never verifies.

`{CRYPT}` uses PHP's `crypt()`: no yescrypt (`$y$`, `$gy$`) or scrypt (`$7$`), and DES checks only 8 characters. A
plaintext password starting with a `{scheme}` prefix never verifies.

This means simple bind authentication works out of the box with any backend that stores `userPassword` on entries —
no additional configuration required.

### Custom Bind Name Resolution

By default, the built-in `PasswordAuthenticator` resolves a bind name as a DN first, then as the `uid` of an entry. If
clients bind with another identifier (an email address, etc.), configure `AttributeSearchBindNameResolver` or
supply a custom `BindNameResolverInterface` via `setIdentityResolver()`:

```php
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\AttributeSearchBindNameResolver;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\LdapServer;

$server = new LdapServer(
    (new ServerOptions($databaseConfig))->setIdentityResolver(
        new AttributeSearchBindNameResolver(
            baseDn: 'ou=People,dc=example,dc=com',
            attribute: 'mail',
        ),
    )
);
```

The resolver applies to simple bind, SASL bind, and Password Modify identity resolution. See
[Configuration](Configuration.md#setidentityresolver) for full details.

### Custom Authenticator

For full control — external auth services, custom credential storage, etc. — implement
`PasswordAuthenticatableInterface` and register it:

```php
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Backend\Auth\SaslIdentity;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Sasl\Mechanism\MechanismName;
use SensitiveParameter;

class MyAuthenticator implements PasswordAuthenticatableInterface
{
    public function authenticate(
        string $name,
        #[SensitiveParameter]
        string $password,
    ): AuthenticatedTokenInterface {
        // Your simple-bind credential verification logic.
    }

    public function getSaslIdentity(
        string $username,
        MechanismName $mechanism,
    ): ?SaslIdentity {
        // Return a SaslIdentity with the stored passwords and resolved DN, or null to reject.
        // Challenge mechanisms require a plaintext or recoverable password.
    }
}

$server = new LdapServer(
    (new ServerOptions($databaseConfig))->setPasswordAuthenticator(new MyAuthenticator()),
);
```

## Handling the RootDSE

The server generates the RootDSE. `namingContexts` lists the contexts declared on the `DatabaseConfig`; other
attributes such as `vendorName` come from `ServerOptions`. Every RootDSE attribute is operational. A client must request
`+` or name the attributes it wants. The entry always advertises:

- `supportedControl`:
    - paged results (RFC 2696)
    - server-side sort (RFC 2891)
    - virtual list view (draft-ietf-ldapext-ldapv3-vlv-09)
    - relax rules
    - proxied authorization (RFC 4370)
    - ManageDsaIT (RFC 3296)
    - assertion (RFC 4528)
    - pre-read and post-read (RFC 4527)
    - subtree delete
    - subentries (RFC 3672)
    - the password policy request control
- `supportedExtension`:
    - WhoAmI (RFC 4532)
    - Password Modify (RFC 3062)
    - Cancel (RFC 3909)
- `supportedFeatures`:
    - all operational attributes via `+` (RFC 3673)
    - absolute true and false filters (RFC 4526)
- `supportedLDAPVersion`: `3`
- `subschemaSubentry`: `cn=Subschema`

Depending on the configuration, it also advertises:

- StartTLS (RFC 4511) in `supportedExtension` when an SSL certificate is configured
- `supportedSASLMechanisms` when SASL mechanisms are configured
- the content synchronization control (RFC 4533) and the password policy state forward extension when the server is a
  replication provider with a change journal (see [Replication](Replication.md))
- `vendorVersion` and `altServer` when they are set in `ServerOptions`

A proxy server forwards RootDSE requests to the upstream automatically.

## SASL Authentication

The server supports SASL bind requests. Only `EXTERNAL` is allowed by default, for servers that validate client
certificates. The offered mechanisms are advertised to clients through the `supportedSaslMechanisms` RootDSE attribute.

The manager changes them on a running server, which offers them to new connections:

```ldif
dn: cn=auth,cn=shared
changetype: modify
add: freeDSxAuthSaslMechanism
freeDSxAuthSaslMechanism: PLAIN
freeDSxAuthSaslMechanism: SCRAM-SHA-256
-
```

To set them for the first start, see [saslMechanisms](Configuration.md#saslmechanisms).

All SASL mechanisms are handled through `PasswordAuthenticatableInterface`. No separate interface or backend
modification is needed.

### PLAIN Mechanism

The `PLAIN` mechanism extracts the username and password from the SASL credentials and calls
`PasswordAuthenticatableInterface::getSaslIdentity()`. The built-in `PasswordAuthenticator` then verifies the
supplied password against the stored `userPassword` using `PasswordStorageService`, which supports the schemes listed
above and plaintext. No additional configuration is needed beyond enabling the mechanism.

> [!NOTE]
> PLAIN transmits credentials in cleartext. Only enable it when the connection is protected by TLS (StartTLS
> or `setUseSsl`).

### Challenge-Based Mechanisms (CRAM-MD5 and SCRAM)

`CRAM-MD5` and the `SCRAM-*` family are challenge-response mechanisms. The server issues a challenge
to the client and verifies the response against what `PasswordAuthenticatableInterface::getSaslIdentity()` returns.

`CRAM-MD5` needs a cleartext or `{CLEAR}` password. `SCRAM-SHA-256` also verifies against a stored
[SCRAM-SHA-256 verifier](Configuration.md#passwordconfigsetstorage), and the other SCRAM variants need cleartext.
Accounts hashed with bcrypt or argon2id bind only with `PLAIN` or a simple bind.

A SCRAM name is resolved by the configured identity resolver; a DN is refused, other than the manager's or a node's. A
new replica refuses SCRAM binds with `unavailable` until it has synced the shared configuration.

DIGEST-MD5 is not offered, as RFC 6331 moved it to Historic. Use `SCRAM-SHA-256` instead.

### Identity Resolution for SASL

The built-in `PasswordAuthenticator` resolves SASL identities using a resolver chain. A full DN is tried first;
if that lookup returns no entry, the configured resolver (or `AttributeSearchBindNameResolver` searching by `uid`
by default) is applied. This same chain also drives simple bind and Password Modify identity resolution.

Configure the resolver via `setIdentityResolver()` when your directory uses a different attribute or a restricted
search base:

```php
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\AttributeSearchBindNameResolver;
use FreeDSx\Ldap\ServerOptions;

$options = (new ServerOptions($databaseConfig))
    ->setIdentityResolver(
        new AttributeSearchBindNameResolver(
            baseDn: 'ou=People,dc=example,dc=com',
            attribute: 'mail',
        ),
    );
```

**SCRAM variants**: `SCRAM-SHA-256` is the recommended choice for new deployments
([RFC 7677](https://www.rfc-editor.org/rfc/rfc7677) standardises it as the preferred mechanism). The others are listed
in [saslMechanisms](Configuration.md#saslmechanisms).

The channel-binding (`-PLUS`) variants are not offered, as PHP exposes no TLS channel binding data to bind them to.

## StartTLS SSL Certificate Support

To allow clients to issue a StartTLS command against the LDAP server you need to provide an SSL certificate, key, and
key passphrase/password (if needed) when constructing the server class. If these are not present then the StartTLS
request will not be supported.

Adding the generated certs and keys on construction:

```php
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\LdapServer;

$options = new ServerOptions($databaseConfig);
$options->getNetworkConfig()
    # The key can also be bundled in this cert
    ->setSslCert('/path/to/cert.pem')
    # The key for the cert. Not needed if bundled above.
    ->setSslCertKey('/path/to/cert.key')
    # The password/passphrase to read the key (if required)
    ->setSslCertPassphrase('This-Is-My-Secret-Password');

$server = new LdapServer($options);

$server->run();
```

## Password Modify Extended Operation

The server supports RFC 3062 Password Modify (OID `1.3.6.1.4.1.4203.1.11.1`). Authenticated clients may change
their own password or — if permitted by the configured access control — another user's password.

### Self-service password change

A client changes its own password by omitting `userIdentity`. The server resolves the target entry from the bound
DN. Supply the current password in `oldPassword` for verification:

```php
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;

$client->sendAndReceive(
    new PasswordModifyRequest(null, 'currentPassword', 'newPassword'),
);
```

### Server-generated passwords

Omit `newPassword` to let the server generate a secure random password. The generated password is returned in the
response:

```php
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\Response\PasswordModifyResponse;

/** @var PasswordModifyResponse $response */
$response = $client->sendAndReceive(
    new PasswordModifyRequest(null, 'currentPassword', null),
)->getResponse();

$generated = $response->getGeneratedPassword(); // a random string of at least 16 characters
```

A generated password is at least as long as the target's `pwdMinLength`. Pair a generated reset with `pwdMustChange` to
make the user choose their own password at the next bind.

### Admin password reset

An admin may reset another user's password by supplying a `userIdentity`. The identity is resolved using the same
chain as bind operations: a full DN, or any name your configured `setIdentityResolver()` understands. It may also
carry an RFC 4513 `dn:` or `u:` prefix in any case. The prefix is removed before the name is resolved:

```php
$client->sendAndReceive(
    new PasswordModifyRequest('cn=user,dc=example,dc=com', null, 'resetPassword'),
);
```

### Access control

Password Modify is allowed to whoever may change `userPassword` with a plain modify. See
[Password Changes](Access-Control.md#password-changes) for rule configuration. Anonymous access is always denied before the
handler runs when `requireAuthentication` is enabled (the default).
