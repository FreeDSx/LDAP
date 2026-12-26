Upgrading from 0.x to 1.0
=======================

* [Client Changes](#client-changes)
    * [SASL Bind](#sasl-bind)
    * [SASL Mechanisms](#sasl-mechanisms)
    * [Client Options](#client-options)
    * [Escaping Values](#escaping-values)
    * [VLV Typedown](#vlv-typedown)
* [Decoding Protocol Elements](#decoding-protocol-elements)
* [Server Changes](#server-changes)
    * [Server Options](#server-options)
    * [Constructing a Proxy Server](#constructing-a-proxy-server)
    * [Custom ServerRunners Removed](#custom-serverrunners-removed)
    * [Migrating from RequestHandlerInterface to LdapBackendInterface](#migrating-from-requesthandlerinterface-to-ldapbackendinterface)

## Client Changes

### SASL Bind

`LdapClient::bindSasl()` and `Operations::bindSasl()` now take `?MechanismName` instead of `string` for the mechanism
parameter. Pass `null` (or omit it) to auto-select from the server's advertised mechanisms.

**Before**:

```php
$client->bindSasl($options, 'DIGEST-MD5');
$client->bindSasl($options); // auto-select
```

**After**:

```php
use FreeDSx\Sasl\Mechanism\MechanismName;

$client->bindSasl($options, MechanismName::DIGEST_MD5);
$client->bindSasl($options); // auto-select (null)
```

### SASL Mechanisms

Auto-selecting now prefers SCRAM over DIGEST-MD5 and CRAM-MD5. Pass `ScramOptions` when the server offers SCRAM, or name
the mechanism to use.

A SCRAM or DIGEST-MD5 bind now throws a `BindException` when the server accepts it without proving that it knows the
password. A wrong proof throws a `SaslException`. The connection is closed in both cases.

The DIGEST-MD5 integrity and privacy security layers are removed, along with the `use_integrity` and `use_privacy`
options. Use TLS to protect the connection instead.

### Client Options

When instantiating the `LdapClient`, options are now an options object instead of an associative array.

**Before**:

```php
use FreeDSx\Ldap\LdapClient;

$ldap = new LdapClient([
    # Servers are tried in order until one connects
    'servers' => ['dc1', 'dc2'],
    # The base_dn is used as the default for searches
    'base_dn' => 'dc=example,dc=local'
]);
```

**After**:

```php
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\ClientOptions;

$ldap = new LdapClient(
    (new ClientOptions)
        # Servers are tried in order until one connects
        ->setServers(['dc1', 'dc2'])
        # The base_dn is used as the default for searches
        ->setBaseDn('dc=example,dc=local')
);
```

### Escaping Values

`Rdn::escape()`, `Attribute::escape()` and `escapeAll()` now escape every value. In 0.x, a value made only of `\XX`
sequences was returned unchanged. Pass each a raw value once, and do not escape their output again.

```php
# 0.x returned '\61\64'
Attribute::escape('\61\64'); // '\5c61\5c64'
```

### VLV Typedown

A VLV search that starts at a value now takes the value alone, which is compared against the primary sort key. The
filter it used to take was sent in an encoding the VLV draft does not define, and a 1.0 server or proxy answers that
encoding with a protocol error.

* `Vlv::useFilter()` is replaced by `Vlv::startAtValue()`.
* `Controls::vlvFilter()` is replaced by `Controls::vlvAssertion()`.
* `VlvControl::getFilter()` and `setFilter()` are replaced by `getAssertion()` and `setAssertion()`.
* The `VlvControl` constructor's fifth parameter is now `?string $assertion` in place of a `GreaterThanOrEqualFilter`.

**Before**:

```php
$vlv->useFilter(Filters::gte('sn', 'Smith'));
```

**After**:

```php
$vlv->startAtValue('Smith');
```

## Decoding Protocol Elements

The client and server now decode received messages internally. The static `fromAsn1()` method is removed from
`ProtocolElementInterface` and from every request, response, control and search filter class, along with the protected
helpers it used, such as `Control::decodeEncodedValue()`. `toAsn1()` is unchanged.

A control or extended response the library does not decode into its own class arrives as a generic `Control` or
`ExtendedResponse`. Read its encoded value with `getValue()` and decode it with `freedsx/asn1`.

`ExtendedResponseFactory` and `FilterFactory` are removed. A custom extended response class can no longer be registered
for the client. A password modify response is still returned as a `PasswordModifyResponse`.

# Server Changes

## Server Options

When instantiating the `LdapServer`, options are now an options object instead of an associative array. It requires a
`DatabaseConfig` holding the storage and at least one naming context: the suffix every entry the server holds falls
under.

**Before**:

```php
use FreeDSx\Ldap\LdapServer;

$ldap = new LdapServer([
    'dse_alt_server' => 'dc2.local',
    'port' => 33389,
]);
```

**After**:

```php
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\ServerOptions;

$ldap = new LdapServer(
    (new ServerOptions(
        DatabaseConfig::forSqlite(
            '/var/lib/myapp/ldap.sqlite',
            ['dc=example,dc=com'],
        ),
        NetworkConfig::withPort(33389),
    ))->setDseAltServer('dc2.local'),
);
```

## Request Limits

A client without an authenticated bind may send requests of at most 256 KiB, and a larger one ends its connection. If
clients write large entries without binding, raise or disable the limit:

```php
$options->getNetworkConfig()->setMaxAnonymousRequestSize(0);
```

Other limits apply to every request as well, such as 1,000 changes per modify request and 100 controls per request. See
[Request Limits](docs/Server/Configuration.md#request-limits) for the full list.

## Constructing a Proxy Server

A proxy is now a dedicated `LdapProxyServer` constructed with a single `ProxyOptions` object, instead of
`LdapServer::makeProxy()` with associative arrays. `ProxyOptions` carries the proxy's own listener config
(`ProxyServerOptions`) and the upstream `ClientOptions`.

**Before**:

```php
use FreeDSx\Ldap\LdapServer;

$server = LdapServer::makeProxy(
    // The LDAP server to proxy connections to...
    'ldap.example.com',
    // Any additional LdapClient options for the proxy...
    [
         // Perhaps the server to proxy is on some non-standard port?
        'port' => 3389,
    ],
    // Any additional LdapServer options. In this case, also run this server over port 3389
    [
        'port' => 3389,
    ]
);
```

**After**:

```php
use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\LdapProxyServer;
use FreeDSx\Ldap\ProxyOptions;
use FreeDSx\Ldap\ProxyServerOptions;
use FreeDSx\Ldap\Server\Config\NetworkConfig;

$server = new LdapProxyServer(new ProxyOptions(
    // The proxy's own listener (its port, downstream TLS, etc.).
    serverOptions: new ProxyServerOptions(
        (new NetworkConfig())->setPort(3389),
    ),
    // The upstream LDAP server to forward connections to.
    clientOptions: (new ClientOptions())
        ->setServers(['ldap.example.com'])
        ->setPort(3389),
));
```

## Custom ServerRunners Removed

Previously, when constructing a `LdapServer` instance you could pass in a second param with an object implementing `ServerRunnerInterface`.
Custom runners are no longer supported, as the server's startup checks, connection limits, drains and reloads live in its
own runners. Choose one of the built-in runners with a `RunnerConfig` instead (see
[Runner Configuration](docs/Server/Configuration.md#runner-configuration)).

**Before**:

```php
use FreeDSx\Ldap\LdapServer;
use App\MyServerRunner;

$ldap = new LdapServer(
    [],
    new MyServerRunner(),
);
```

**After**:

```php
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\ServerOptions;

$ldap = new LdapServer(
    (new ServerOptions(DatabaseConfig::inMemory(['dc=example,dc=com'])))
        ->setRunnerConfig(RunnerConfig::forSwoole(workers: 1)),
);
```

## Migrating from RequestHandlerInterface to LdapBackendInterface

`RequestHandlerInterface`, `GenericRequestHandler`, `PagingHandlerInterface`, and related classes have been removed.
The server now works with a single backend object that implements `LdapBackendInterface` (read-only) or
`WritableLdapBackendInterface` (read-write). Paging is handled automatically by the backend via PHP generators —
no separate paging handler is needed.

**Before** (0.x `RequestHandlerInterface`):

```php
use FreeDSx\Ldap\Entry\Entries;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Server\RequestContext;
use FreeDSx\Ldap\Server\RequestHandler\GenericRequestHandler;

class MyHandler extends GenericRequestHandler
{
    public function bind(
        RequestContext $context,
        string $username,
        string $password,
    ): bool {
        return $username === 'admin' && $password === 'secret';
    }

    public function search(
        RequestContext $context,
        SearchRequest $request,
    ): Entries {
        return new Entries();
    }
}

$server = new LdapServer(
    (new ServerOptions)
        ->setRequestHandler(new MyHandler())
);
```

**After** (1.0 `LdapBackendInterface`):

```php
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;
use FreeDSx\Ldap\Server\Backend\LdapBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use Generator;

class MyBackend implements LdapBackendInterface
{
    public function search(
        SearchRequest $request,
        ControlBag $controls = new ControlBag(),
    ): EntryStream {
        // Return an EntryStream wrapping a generator of candidate entries.
        // Paging is handled automatically.
        return new EntryStream($this->yieldNothing());
    }

    private function yieldNothing(): Generator
    {
        yield from [];
    }

    public function get(Dn $dn): ?Entry
    {
        return null;
    }

    public function compare(
        Dn $dn,
        EqualityFilter $filter,
    ): bool {
        throw new OperationException(
            sprintf('No such object: %s', $dn->toString()),
            ResultCode::NO_SUCH_OBJECT,
        );
    }
}

$server = (new LdapServer())
    ->useBackend(new MyBackend());
```

### Authentication

The `bind()` method on `GenericRequestHandler` has been replaced by `PasswordAuthenticatableInterface`. Authentication
is now a separate concern decoupled from the backend.

**Default behaviour**: if your backend stores a `userPassword` attribute on entries, the built-in `PasswordAuthenticator`
verifies credentials automatically — no extra code needed. Supported schemes: `{SHA}`, `{SSHA}`, `{MD5}`, `{SMD5}`,
and plaintext.

**Custom authentication**: implement `PasswordAuthenticatableInterface` on your backend (or on a dedicated class) to
replicate the old `bind()` behaviour:

```php
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Backend\LdapBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use Generator;
use SensitiveParameter;

class MyBackend implements LdapBackendInterface, PasswordAuthenticatableInterface
{
    public function search(
        SearchRequest $request,
        ControlBag $controls = new ControlBag(),
    ): EntryStream {
        return new EntryStream($this->yieldNothing());
    }

    private function yieldNothing(): Generator
    {
        yield from [];
    }

    public function get(Dn $dn): ?Entry
    {
        return null;
    }

    public function compare(
        Dn $dn,
        EqualityFilter $filter,
    ): bool {
        throw new OperationException(
            sprintf('No such object: %s', $dn->toString()),
            ResultCode::NO_SUCH_OBJECT,
        );
    }

    public function verifyPassword(
        string $name,
        #[SensitiveParameter] string $password,
    ): bool {
        return $name === 'cn=admin,dc=example,dc=com' && $password === 'secret';
    }

    public function getPassword(string $username, string $mechanism): ?string
    {
        // Return a plaintext password for challenge SASL mechanisms (CRAM-MD5, SCRAM-*, etc.),
        // or null to disable challenge SASL for this user.
        return null;
    }
}
```

The use of `PasswordAuthenticatableInterface` on the backend is automatically detected. Alternatively, register a
standalone authenticator:

```php
$server = (new LdapServer())
    ->useBackend(new MyBackend())
    ->usePasswordAuthenticator(new MyAuthenticator());
```

### Write operations

`add()`, `delete()`, `update()`, and `move()` are now part of `WritableLdapBackendInterface`. Each operation receives
a typed command object. Use `WritableBackendTrait` to implement the dispatch automatically:

```php
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Write\Command\AddCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\DeleteCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\MoveCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\WritableBackendTrait;
use FreeDSx\Ldap\Server\Backend\Write\WritableLdapBackendInterface;
use Generator;

class MyBackend implements WritableLdapBackendInterface
{
    use WritableBackendTrait;

    public function search(
        SearchRequest $request,
        ControlBag $controls = new ControlBag(),
    ): EntryStream {
        return new EntryStream($this->yieldNothing());
    }

    private function yieldNothing(): Generator
    {
        yield from [];
    }

    public function get(Dn $dn): ?Entry
    {
        return null;
    }

    public function compare(
        Dn $dn,
        EqualityFilter $filter,
    ): bool {
        // $dn     — Dn of the entry to compare against
        // $filter — EqualityFilter: the attribute-value assertion
        // Throw OperationException(NO_SUCH_OBJECT) if the entry does not exist.
        throw new OperationException(
            sprintf('No such object: %s', $dn->toString()),
            ResultCode::NO_SUCH_OBJECT,
        );
    }

    public function add(AddCommand $command): void
    {
        // $command->entry — Entry to persist
    }

    public function delete(DeleteCommand $command): void
    {
        // $command->dn — Dn of the entry to remove
    }

    public function update(UpdateCommand $command): void
    {
        // $command->dn      — Dn of the entry to modify
        // $command->changes — Change[] of attribute changes
    }

    public function move(MoveCommand $command): void
    {
        // $command->dn           — current entry Dn
        // $command->newRdn       — new relative Dn
        // $command->deleteOldRdn — bool
        // $command->newParent    — ?Dn new parent
    }
}
```

Implement `WritableLdapBackendInterface` instead of `LdapBackendInterface` when your backend supports write operations.

### Paging

Paging no longer requires a `PagingHandlerInterface` implementation. Return a `Generator` from `search()` and the
the backend automatically slices it into pages when a client sends a paged search control. The `supportedControl`
attribute of the RootDSE is populated automatically when a backend is configured.

### Proxy server

A forwarding proxy is now its own `LdapProxyServer` constructed from a `ProxyOptions` object. See
[Constructing a Proxy Server](#constructing-a-proxy-server) above.
