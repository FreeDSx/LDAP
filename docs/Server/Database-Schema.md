# Database Schema (PDO Storage)

The SQLite and MySQL storage backends keep their tables under a fixed schema. The schema ships with the library as SQL
files, so you can apply and version it with your own database tooling. This page covers how the schema is created and
how to manage it yourself.

* [Automatic Setup](#automatic-setup)
* [The Schema Files](#the-schema-files)
* [Managing the Schema Yourself](#managing-the-schema-yourself)
* [Versioning](#versioning)
* [Rebuilding the Indexes](#rebuilding-the-indexes)
* [Changing the Naming Contexts](#changing-the-naming-contexts)
* [The Linked Attribute Tables](#the-linked-attribute-tables)
* [The Change Journal Tables](#the-change-journal-tables)

## Automatic Setup

By default the SQLite and MySQL adapters create their tables once at startup, using `CREATE TABLE IF NOT EXISTS`, so a
fresh database just works and a restart is a no-op. This is convenient for testing and development use.

Automatic setup never runs migration deltas, so it does not upgrade an existing database to a newer schema; it only
brings a fresh one up to the current baseline.

## The Schema Files

The schema ships in the package under `resources/pdo-schema`:

* `resources/pdo-schema/<dialect>/baseline.sql` is the current full schema. Applying it to a fresh database produces a
  working directory, and applying it again is a no-op.
* `resources/pdo-schema/<dialect>/migrations/` holds versioned delta files, named `V<n>__<description>.sql`, added when the
  schema changes.

Point your migration tool at these files, or copy them into your project. To get the exact schema your server would
create, including any substring index tables and the record of which index it uses, as one script:

```php
file_put_contents('schema.sql', $server->schemaDdl());
```

## Managing the Schema Yourself

For a managed database you usually want to apply schema changes with your own tooling rather than have the library issue
DDL on startup. Turn automatic setup off with the `initializeSchema` flag on the `PdoConfig`, then pass the config to
the `DatabaseConfig` given to `ServerOptions`:

```php
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;

$databaseConfig = new DatabaseConfig(
    PdoConfig::forSqlite('/var/lib/freedsx/directory.sqlite')
        ->setInitializeSchema(false),
    ['dc=example,dc=com'],
);
```

With it off, the adapter never runs any DDL. Creating and updating the tables is entirely up to you, using
the schema files above. The library does not migrate your database; it ships the schema, and you decide when and how to
apply it.

## Versioning

A database records the schema revision it was created from in the `ldap_schema_version` table. Each release notes any
schema change in the CHANGELOG, so you can tell whether an upgrade needs a migration and which delta to apply. A fresh database applies the baseline; an
existing database applies the delta files newer than its current version, with your own migration tool.

## Rebuilding the Indexes

The secondary index tables are derived from each entry as it is written, so a change to how values are indexed only
reaches entries stored afterwards. Rebuild them with `reindex()`:

```php
$server->reindex();
```

It re-stores every entry in one transaction, leaving operational attributes untouched and journaling nothing. Run it
after enabling substring indexing, changing which attributes it covers, changing an attribute's `EQUALITY` or
`SUBSTR` rule, changing which linked attributes a structural class allows, or upgrading to a release whose CHANGELOG
notes a change to how values are indexed. It rewrites every row, so treat it as maintenance rather than a startup step.
Under the Swoole runner, call it inside `Swoole\Coroutine\run()` (see [LDIF Data](General-Usage.md#ldif-data)).

It also rebuilds the normalized key each entry's DN is found by. If two entries' DNs now share one key, it stops and
changes nothing until one of them is renamed. Every server with its own database needs its own run, replicas included.

Run it while no other server process writes to the same database. SQLite holds other writers off for the whole run;
MySQL does not.

## Changing the Substring Index

The database records the [substring index](General-Usage.md#setsubstringindexmode) it uses. To change it:

1. Stop the server.
2. Run `reindex()` with the new mode configured.
3. Start the server with that mode.

The old index stays until the run commits, and the run needs free disk about the size of the database. Under automatic
setup, a database that holds entries but records no index, such as one from an earlier release, needs a `reindex()`
before it starts. Create a database you manage yourself from `schemaDdl()`, which records the index.

## Changing the Naming Contexts

Entries stored under a [naming context](Configuration.md#setnamingcontexts) that is no longer declared refuse the start
and offline writes.

* **Widened** (`dc=example,dc=com` to `dc=com`): run `reindex()` to move the entries into the context their DN now falls
  in.
* **Removed**: delete the context's entries over LDAP before dropping it from the declaration. A subtree delete at the
  root is refused: subtree-delete each entry beneath it, then delete the root.
* **Narrowed**: entries left outside every declared context cannot be moved, and `reindex()` stops on the first one.
  Dump each context you keep, with its base DN, and seed it into a new database.

## The Linked Attribute Tables

Values of an attribute the schema marks `X-LINKED` live in `entry_attribute_links`, one row per value, referencing the
target entry by its id rather than sitting in the entry's own row. See
[Linked Attributes](Schema.md#linked-attributes) for what that means for a client.

Both ends reference `entries` with `ON DELETE CASCADE`, which is what drops a reference when its target is deleted and
what makes a rename visible without writing the referring entry. On SQLite that depends on `PRAGMA foreign_keys = ON`,
issued on every connection; a custom `sessionStatements` list that drops it leaves references pointing at entries that
no longer exist.

A value naming an entry that is not stored yet is held in `entry_link_pending`, invisible to reads, and promoted once
an entry with that DN arrives. Client writes never leave anything pending, since an unresolvable name is refused
outright. The table is there for bulk loads and replication, where entries can arrive in any order.

`reindex()` re-resolves the references as it re-stores each entry.

## The Change Journal Tables

When [directory synchronization](Replication.md) is enabled, the schema also includes the change journal tables
(`ldap_change_journal`, `ldap_change_journal_seq` and `ldap_change_journal_floor`). They are versioned and migrated
the same way as the rest of the schema.

The journal has two roles: a replication window that consumers read, and, when configured, a durable audit record of
changes. A replication consumer can always recover by doing a full refresh, but the audit record cannot be recovered
once it is discarded, so migrate the journal tables like any other table.
