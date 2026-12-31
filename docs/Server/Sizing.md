# Server Sizing

How much memory, and how many open files and processes, the server needs for the connections it serves.

* [Memory for Each Connection](#memory-for-each-connection)
* [The Memory Allocator on Linux](#the-memory-allocator-on-linux)
* [Limiting the Server's Memory](#limiting-the-servers-memory)
    * [PCNTL](#pcntl)
    * [Swoole](#swoole)
    * [Fiber](#fiber)
* [PHP's memory_limit](#phps-memory_limit)
* [In-memory Storage](#in-memory-storage)
* [The Request Budget](#the-request-budget)
* [Open Files, Processes and Database Connections](#open-files-processes-and-database-connections)

## Memory for Each Connection

| Runner                                                                   | Each connection | 1,024 connections   |
|--------------------------------------------------------------------------|-----------------|---------------------|
| PCNTL                                                                    | About 9.5 MiB   | 9.6 GiB (estimated) |
| PCNTL with opcache (`opcache.enable_cli=1`)                              | About 3.5 MiB   | 3.6 GiB             |
| Swoole                                                                   | About 0.65 MiB  | 0.65 GiB            |
| Swoole with the [allocator setting](#the-memory-allocator-on-linux) below | About 0.4 MiB   | 0.4 GiB             |
| Fiber                                                                    | About 0.07 MiB  | 0.07 GiB            |

Opcache is off by default on the command line. Turning it on lets PCNTL processes share the code they load.

Also allow for:

* 7 MiB for each argon2id password being verified at that moment, at the default cost.
* About 0.4 MiB for each request in progress on Fiber.
* About 0.7 MiB more for each connection using TLS, measured on PCNTL.
* Up to 256 MiB of the SQLite database file mapped into memory, shared between processes, which the system can reclaim.
  With a larger file, add up to 2 MiB for each connection on PCNTL.

These were measured on Linux with SQLite storage and 10,000 entries. Each client bound with an argon2id password, then
searched, modified and compared entries. Clients with larger requests or results need more.

> [!NOTE]
> Tools such as `top` overstate every runner, since they count shared memory more than once.

## The Memory Allocator on Linux

On distributions that use glibc (most, but not Alpine), set `MALLOC_MMAP_THRESHOLD_` to `131072` in the server's
environment. The name ends in an underscore. It is a glibc setting, described in
[mallopt(3)](https://man7.org/linux/man-pages/man3/mallopt.3.html). It must be set before PHP starts, and is ignored if
`php` was given capabilities with `setcap`.

From a shell:

```bash
MALLOC_MMAP_THRESHOLD_=131072 php server.php
```

In a systemd unit:

```ini
[Service]
Environment=MALLOC_MMAP_THRESHOLD_=131072
```

In a Dockerfile:

```dockerfile
ENV MALLOC_MMAP_THRESHOLD_=131072
```

Without it, glibc keeps memory freed by an argon2id bind instead of returning it to the system:

* Each Swoole connection holds about 0.65 MiB rather than 0.4 MiB.
* A PCNTL connection that binds more than once holds about 7 MiB more.

## Limiting the Server's Memory

[setMemoryLimit](Configuration.md#setmemorylimit) sets the memory the server's processes may use together.

### PCNTL

The limit sets how many connections the server accepts. Each one counts as:

* 12 MiB, or 6 MiB with opcache on.
* Room for one request of the largest size allowed (about 5.75 MiB at the defaults), or
  [setMaxHeldRequestSize](Configuration.md#setmaxheldrequestsize) when it is set.

After a reload, open connections keep the room they had. The total can exceed the limit until they close.

The limit does not count the background task processes or passwords being verified. Leave room for them.

### Swoole

Each process gets an even share as its `memory_limit`, including the one that runs background tasks. Auto-detection
starts only as many workers as can have 128M each, or more when
[setMaxRequestSize](Configuration.md#setmaxrequestsize) needs it.

The limit does not count what connections hold outside of PHP's own memory. Leave room for the full amount in the
[table above](#memory-for-each-connection).

Each connection runs on a 256 KiB stack. Your own code, such as an authenticator, can run out if it nests hundreds of
calls through built-in PHP functions. The request is then denied or fails, and the log does not say why. If that
happens, set a larger size before starting the server:

```php
Swoole\Coroutine::set(['c_stack_size' => 1_048_576]);
```

### Fiber

Each process gets an even share as its `memory_limit`, and auto-detection counts as on Swoole. The limit does not count
what connections hold outside of PHP's own memory, such as the [stack](Configuration.md#setfiberstacksize) each
connection runs on.

With SQLite or MySQL these processes share three quarters. The [query workers](Configuration.md#setmaxqueryworkers) share
the rest, with at least 64 MiB allowed for each. A query worker uses about 12 MiB, and several times the size of an entry
while it reads or writes a large one.

## PHP's memory_limit

Each server process needs a `memory_limit` of at least 128M, and more with in-memory storage. A server refuses to start
when its limit leaves too little, once the directory is loaded, to hold one request of the largest size allowed.

PHP does not count the memory SQLite uses. [setSqliteHeapLimit](General-Usage.md#setsqliteheaplimit) limits that for
each process, apart from the database file mapped into memory.

## In-memory Storage

Every entry is kept in the server process: roughly 8 to 10 KiB for a small entry, and about 23 KiB for a person with a
typical set of attributes. Most searches scan every entry in scope, which makes it a poor fit for a large directory.

## The Request Budget

Each process limits how much memory the requests it is handling may use together. This keeps a few large requests from
using up its `memory_limit`. Pages of a paged search and VLV windows count too, until they are sent.

The budget is half of what `memory_limit` leaves once the server is ready, about 56 MiB at 128M.
[setMaxHeldRequestSize](Configuration.md#setmaxheldrequestsize) sets it directly. While a request arrives it counts as
about 2.3 times its size, or 5.75 MiB for the largest allowed by default. One that finds no room waits, or is refused
with `BUSY`.

One identity may use a quarter of the budget, and always enough for one request of the largest size.

Connections served by the same process share its budget. An application that binds all of its connections as one account
gets a quarter of it, about 14 MiB at 128M, or two of the largest requests at once. If its clients see `BUSY`, raise
`memory_limit`, or [setMemoryLimit](Configuration.md#setmemorylimit) when it is set.

On PCNTL, each connection has a budget of its own. [setMemoryLimit](Configuration.md#setmemorylimit) can lower it to the
room [counted for the connection](#pcntl). A request that needs more is refused with `ADMIN_LIMIT_EXCEEDED`, such as one
adding tens of thousands of members to a group. Split the request, or set
[setMaxConnections](Configuration.md#setmaxconnections) below the number accepted, to give each connection more room.

## Open Files, Processes and Database Connections

* PCNTL runs one process for each connection. Check `ulimit -u`, and the process limit of the container or service.
* Swoole and Fiber need up to 3 open files for each connection with SQLite. With MySQL, Swoole needs 2 and Fiber 1.
  `ulimit -n` applies to each worker, and Swoole does not always spread connections evenly between them.
* Before PHP 8.6, a Fiber worker serves only the connections among its first 1,024 open files, whatever `ulimit -n`
  allows. See [Connections on the Fiber runner](Configuration.md#connections-on-the-fiber-runner).
* MySQL storage needs one database connection for each client, or on Fiber for each
  [query worker](Configuration.md#setmaxqueryworkers). MySQL allows 151 by default. Raise its `max_connections` above
  [setMaxConnections](Configuration.md#setmaxconnections).
