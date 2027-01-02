Schema Validation
=================

* [Default Behavior](#default-behavior)
* [What Gets Validated](#what-gets-validated)
* [Entry Requirements](#entry-requirements)
    * [extensibleObject](#extensibleobject)
* [Validation Mode](#validation-mode)
    * [SchemaConfig:setValidationMode](#schemaconfigsetvalidationmode)
* [Custom Schema](#custom-schema)
    * [Adding a Schema](#adding-a-schema)
    * [Leaving Out or Replacing NIS](#leaving-out-or-replacing-nis)
    * [Custom Sources](#custom-sources)
        * [What Is Not Read](#what-is-not-read)
        * [SchemaLoadMode](#schemaloadmode)
    * [Confidential Attributes](#confidential-attributes)
* [Linked Attributes](#linked-attributes)
    * [What Changes for a Linked Attribute](#what-changes-for-a-linked-attribute)
    * [How Many Values a Read Returns](#how-many-values-a-read-returns)
    * [Back-Links](#back-links)
* [How Many Values an Attribute May Hold](#how-many-values-an-attribute-may-hold)
    * [Raising or Lowering the Limit](#raising-or-lowering-the-limit)
* [Operational Attributes](#operational-attributes)
* [String Matching and Internationalization (RFC 4518)](#string-matching-and-internationalization-rfc-4518)

Configuring backend storage automatically enables schema validation using the built-in RFC 4519 schema in
`Strict` mode.

## Default Behavior

```php
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\ServerOptions;

$server = new LdapServer(new ServerOptions(DatabaseConfig::forSqlite(
    '/var/lib/myapp/ldap.sqlite',
    ['dc=example,dc=com'],
)));
```

## What Gets Validated

Every `add`, `modify` and `modify DN` is checked before reaching storage:

- At least one structural `objectClass` known to the schema is present.
- Every `objectClass` value is defined by the schema.
- All `MUST` attributes for the object class chain are present.
- No attributes outside the `MUST` + `MAY` set appear (unless `extensibleObject` is included).
- Single-valued attributes carry at most one value.
- No attribute holds more values than its limit allows.
- Attributes marked `NO-USER-MODIFICATION` are not writable by clients.
- Values conform to their attribute's syntax, and so do RDN values.
- No attribute is given twice, and no value is repeated under an equivalent spelling.
- The structural object class of an existing entry does not change.
- Naming attributes have an equality matching rule, and none of them is operational or linked.
- An RDN names each attribute type once.

Failures return one of these codes, with a diagnostic naming the attribute or class:

| Result code                      | Rule                                                                            |
|----------------------------------|---------------------------------------------------------------------------------|
| `objectClassViolation` (65)      | The structural class, `MUST` and `MAY` attributes, an undefined object class    |
| `undefinedAttributeType` (17)    | An attribute type the schema does not define                                    |
| `invalidAttributeSyntax` (21)    | A value that does not conform to its syntax                                     |
| `invalidDNSyntax` (34)           | An RDN value that does not conform to its syntax, an RDN naming a type twice    |
| `constraintViolation` (19)       | Several values on a single-valued attribute, a `NO-USER-MODIFICATION` attribute |
| `attributeOrValueExists` (20)    | An attribute given twice, a value repeated under an equivalent spelling         |
| `objectClassModsProhibited` (69) | Changing the structural object class                                            |
| `namingViolation` (64)           | A naming attribute with no equality matching rule, an operational or linked one |
| `adminLimitExceeded` (11)        | An attribute past its [value](Conformance.md#attributes-have-a-value-ceiling) or [description length](Conformance.md#attribute-descriptions-length-limits) limit, or a value or entry past its [size](Conformance.md#value-and-entry-size-limits) limit |

## Entry Requirements

An entry needs a structural `objectClass` the schema recognises and every `MUST` attribute it requires.

```php
use FreeDSx\Ldap\Entry\Entry;

$entry = Entry::fromArray(
    'cn=alice,ou=people,dc=example,dc=com',
    [
        'objectClass' => 'inetOrgPerson',
        'cn'          => 'alice',
        'sn'          => 'Smith',   // MUST for inetOrgPerson
    ],
);
```

### extensibleObject

Adding `extensibleObject` as an auxiliary class lets an entry hold any attribute the schema defines,
whether or not its object classes permit it.

```php
$entry = Entry::fromArray(
    'cn=alice,ou=people,dc=example,dc=com',
    [
        'objectClass' => ['inetOrgPerson', 'extensibleObject'],
        'cn'          => 'alice',
        'sn'          => 'Smith',
        'uidNumber'   => '1001',   // not in inetOrgPerson MAY; allowed via extensibleObject
    ],
);
```

Only the permitted-attribute list is waived. The entry still needs a structural class, still needs every
`MUST` attribute its classes require, and every attribute it holds must be defined by the schema. An
undefined attribute is rejected with `undefinedAttributeType` (17) whether or not `extensibleObject` is
present.

### Carrying an auxiliary class

An auxiliary class such as `pwdPolicy` cannot stand on its own, so pair it with a structural class.
`device` is the conventional carrier:

```php
$entry = Entry::fromArray(
    'cn=default-policy,ou=policies,dc=example,dc=com',
    [
        'objectClass'  => ['top', 'device', 'pwdPolicy'],
        'cn'           => 'default-policy',
        'pwdAttribute' => 'userPassword',
    ],
);
```

## Validation Mode

------------------
#### SchemaConfig:setValidationMode

**Default**: `SchemaValidationMode::Strict`

| Mode      | Behaviour                                                                    |
|-----------|------------------------------------------------------------------------------|
| `Strict`  | Violations are rejected with an LDAP error.                                  |
| `Lenient` | Most violations are logged and the write is allowed.                         |
| `Off`     | Writes pass through without schema checks (and without logging).            |

The storage limits on [value counts](#how-many-values-an-attribute-may-hold) and on
[value and entry sizes](#how-large-a-value-or-entry-may-be) hold in every mode, `Off` included.

`Lenient` logs each relaxed violation as a `ldap.schema.violation` event with `validation_mode: lenient` (see
[Server Logging](Logging.md)). Useful for migrations or editing legacy entries a changed schema would
otherwise make unmodifiable.

`Lenient` and `Off` also store attribute types the schema does not define. Searches and Compare match their values
exactly as stored: presence, equality, approximate and extensible assertions naming no rule work, while substring,
ordering and extensible assertions naming a rule are Undefined.

```php
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Server\Config\SchemaConfig;
use FreeDSx\Ldap\ServerOptions;

$schemaConfig = (new SchemaConfig())
    ->setValidationMode(SchemaValidationMode::Lenient);

$server = new LdapServer(new ServerOptions(
    $databaseConfig,
    schemaConfig: $schemaConfig,
));
```

Beyond the server-wide mode, an authorized client can relax validation for a single Add, Modify or ModifyDN with the
Relax Rules control (logged with `validation_mode: relaxed`). An [access rule](Access-Control.md#controls) has to allow
it. The control waives only the rules the draft RFC names for an existing entry.

| Rule                                                                                                                                         | Relax Rules control | `Lenient` |
|----------------------------------------------------------------------------------------------------------------------------------------------|---------------------|-----------|
| Changing the structural object class                                                                                                         | Waived              | Waived    |
| Writing `createTimestamp`, `modifyTimestamp`, `creatorsName` or `modifiersName`                                                              | Waived              | Waived    |
| Writing `entryUUID` on Add                                                                                                                   | Waived              | Waived    |
| Changing `entryUUID`, writing a derived attribute (such as `entryDN` or `pwdPolicySubentry`) or a back-link such as `memberOf`               | Refused             | Refused   |
| Naming an entry by an operational or linked attribute                                                                                        | Refused             | Refused   |
| Writing any other `NO-USER-MODIFICATION` attribute                                                                                           | Refused             | Waived    |
| Required and allowed attributes, a structural object class, undefined types, undefined object classes, single-valued types, naming attributes | Refused             | Waived    |
| Attribute syntax, the value limit, equivalent values, an attribute description given twice                                                   | Refused             | Refused   |

Each violation is logged and the first that is not waived decides the result code. An entry's identity and the values
the server derives for it are refused with `constraintViolation` in every mode, `Off` included: an entry holds exactly
one `entryUUID`, and a rename may not drop it. An entry named by an operational or linked attribute is refused with
`namingViolation` in every mode as well, and an attribute given twice with `attributeOrValueExists`.

A value a relaxed write supplies for one of these attributes is stored as given. A timestamp may not be in the future,
and `createTimestamp` may not be later than `modifyTimestamp`. A supplied `entryUUID` may not be one another entry holds.
Each of these is refused with `constraintViolation`.

## Custom Schema

The shipped schemas are the RFC 4519/4512 core, the password policy definitions, and the definitions of the server's
own settings. They are always loaded.

The first start also stores the RFC 2307 NIS definitions, as `cn=nis,cn=schema,cn=shared`. They can be
[left out or replaced](#leaving-out-or-replacing-nis).

Schema is written in RFC 4512 description strings, which is the form every directory publishes and the form
`.schema` and `.ldif` schema files use. Load those directly rather than transcribing them. Building definitions in
PHP is for adding a handful of your own.

#### One deliberate divergence from RFC 4519

`groupOfNames` and `groupOfUniqueNames` list their membership attribute as MAY rather than MUST. A group may
therefore hold no members. RFC 4519 makes them mandatory.

The reason is referential integrity. Linked attribute values are kept as references. Removing an entry removes
every membership naming it. The last member leaving would otherwise strand the group in a state no modify could
correct.

This holds for any schema, not just the shipped one. An object class that requires a linked attribute is refused
when the server starts, naming the class and the attribute.

### Adding a Schema

Add a schema under a name of your choice with the [initial settings](Configuration.md#initial-settings):

```php
use FreeDSx\Ldap\Schema\LdifSchemaSource;

$initialSettings->addSchema(
    'acme',
    new LdifSchemaSource('/path/to/acme.ldif'),
);
```

The first start stores it as `cn=acme,cn=schema,cn=shared`, and the stored schema wins from then on.

The [manager](Access-Control.md#manager) can also add one while the server runs:

```ldif
dn: cn=acme,cn=schema,cn=shared
changetype: add
objectClass: freeDSxSchema
cn: acme
attributeTypes: ( 1.3.6.1.4.1.99999.1.1 NAME 'acmeBadge' EQUALITY 2.5.13.2
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 SINGLE-VALUE )
objectClasses: ( 1.3.6.1.4.1.99999.2.1 NAME 'acmePerson' SUP top AUXILIARY
  MAY acmeBadge )
```

Open connections use it from their next request. One that is in the middle of a search is closed. To read the
definitions back, request `attributeTypes`, `objectClasses` and `ldapSyntaxes` by name.

A new schema is refused when it:

- Defines a name or OID the server already defines
- Uses a name that starts with `freeDSx`, or an OID beneath `1.3.6.1.4.1.66207`
- Refers to an attribute, object class, syntax or matching rule that does not exist
- Has a subtype or a [back-link](#back-links) of a password attribute, a
  [confidential attribute](#confidential-attributes), a `freeDSx` attribute or an attribute only the server can write
- Defines a name or OID differently from another stored schema
- Adds a [linked attribute](#linked-attributes) or a back-link while the server runs on in-memory storage

### Leaving Out or Replacing NIS

Remove the NIS schema before the first start to leave it out. Add another in its place to replace it, such as
RFC 2307bis:

```php
$initialSettings
    ->removeSchema('nis')
    ->addSchema(
        'rfc2307bis',
        new LdifSchemaSource('/path/to/rfc2307bis.ldif'),
    );
```

### Custom Sources

Schema that comes from somewhere else, such as a database or a generated definition set, is provided by
implementing `SchemaSourceInterface`:

```php
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaSourceInterface;

final class DatabaseSchemaSource implements SchemaSourceInterface
{
    public function load(): Schema
    {
        // Build and return a Schema.
    }
}
```

Definitions go on the entry under `attributeTypes`, `objectClasses` and `ldapSyntaxes`:

```
dn: cn=Subschema
ldapSyntaxes: ( 1.3.6.1.4.1.99999.3.1 DESC 'Vendor Syntax' )
attributeTypes: ( 1.3.6.1.4.1.99999.1.1 NAME 'myCustomAttr' EQUALITY 2.5.13.2
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 SINGLE-VALUE )
objectClasses: ( 1.3.6.1.4.1.99999.2.1 NAME 'myCustomClass' SUP top STRUCTURAL
  MUST myCustomAttr )
```

To adopt definitions of an existing directory instead, read its subschema entry with `SubschemaLoader` and supply the
ones the server does not already define as a source:

```php
$entry = (new LdapClient())->readOrFail('cn=Subschema', ['+']);

$loaded = (new SubschemaLoader())->fromEntry($entry);
```

The subschema DN varies by vendor (eg. `cn=Subschema` or `cn=schema`). Read it from the Root DSE
`subschemaSubentry` attribute when it is not known ahead of time. A string source is handled by
`fromLdifString()`.

#### What Is Not Read

Matching rules are skipped. An attribute can only use the matching rules the server has.

------------------
#### SchemaLoadMode

Decides what happens when a definition being read cannot be parsed, or references something that does not exist.

**Default**: `SchemaLoadMode::Strict`

| Mode | Malformed definition | Unresolved `SUP`, `SYNTAX`, `MUST` or `MAY` |
| --- | --- | --- |
| `Strict` | fails the load | fails the load |
| `Lenient` | skipped | kept as-is |

Strict suits schema you control. A subschema read from another directory often needs `Lenient`, because RFC 4512
§4.2 makes publishing `ldapSyntaxes` optional and servers do reference syntaxes they never declare.

```php
use FreeDSx\Ldap\Schema\SchemaLoadMode;

$loaded = (new SubschemaLoader(SchemaLoadMode::Lenient))
    ->fromEntry($entry);
```

### Confidential Attributes

An attribute carrying the `X-CONFIDENTIAL` extension is withheld from results and search filters unless the identity
holds a grant for it.

Use `X-SECRET` instead for a password, a private key or the like. It does the same. An `allow` also only reaches the
attribute by name, and the [audit log](Configuration.md#setchangejournalconfig) leaves it out:

```
attributeTypes: ( 1.3.6.1.4.1.99999.1.2 NAME 'secretCode' EQUALITY 2.5.13.5
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 X-SECRET 'TRUE' )
```

See [Confidential Attributes](Access-Control.md#confidential-attributes) for granting access.

## Linked Attributes

An attribute carrying the `X-LINKED` extension holds distinguished names that must resolve to entries in the
directory. The PDO backends keep those values in a table of references to the target entries rather than in the entry
itself:

```
attributeTypes: ( 2.5.4.31 NAME 'member' SUP 2.5.4.49 EQUALITY 2.5.13.1
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 X-LINKED 'TRUE' )
```

The shipped schema declares `member`, `uniqueMember`, `owner`, `seeAlso`, `roleOccupant`, `associatedName`, `manager`,
`secretary` and `freeDSxPasswordPolicy` this way. The point is that a group no longer has to be rewritten to add one member, and that a reference cannot outlive the
entry it names.

An object class may not require a linked attribute. Removing an entry takes every reference to it along, which would
leave such a class without an attribute it requires, so the server refuses to start on a schema that does this.

> [!WARNING]
> Adding or removing `X-LINKED` on existing attributes is not supported.

### What Changes for a Linked Attribute

| Behaviour | Effect |
|---|---|
| A value naming an entry that is not stored | Refused with `constraintViolation`. |
| Reading a value back | The target's current stored DN, not the spelling that was written. |
| A UID after the DN, as `uniqueMember` allows | Kept, and returned after the target's current DN. One longer than 1,023 bits is refused with `adminLimitExceeded`. |
| Renaming the target | The new DN appears, with no write to the referring entry and no change to its `modifyTimestamp`. |
| Deleting the target | The reference goes with it, again with no write to the referring entry. |
| Naming an entry by it | Refused with `namingViolation`. The value follows its target, and an RDN value may not change on its own. |
| Value order | Not necessarily the order written. RFC 4511 leaves it unconstrained. |
| An option-bearing form such as `member;lang-en` | Linked the same way, and kept apart from the attribute's other descriptions. |

A replica leaves such a value out and logs a warning.

Because a delete or rename never writes the referring entry, neither produces a change record for it. A sync consumer
receives the deleted or renamed entry, but nothing for the entries that named it. It has to drop or follow those
references in its own copy, as a FreeDSx replica does, or run a full refresh.

### How Many Values a Read Returns

A read returns at most 1500 values of a linked attribute by default. An attribute cut short is returned under a ranged
name such as `member;range=0-1499`, so a truncated value set can never be mistaken for a complete one, and so it
cannot be written back as if it were whole.

Raise or remove the bound with [maxLinkedValues](Configuration.md#maxlinkedvalues) on the search limits, including
per identity through a search limit rule. A client can read a large attribute either one slice at a time with the range
option, covered in [Range Retrieval](../Client/Range-Retrieval.md), or as entries through a paged search on the
back-link.

The Pre-Read and Post-Read controls return a linked attribute such as `member` in full. They bound a back-link by the
server's `maxLinkedValues` alone, never by a per-identity rule.

The in-memory backend keeps linked values on the entry as written. It does not refuse a name that resolves to nothing,
does not follow a rename, does not remove a reference when its target is deleted, and does not bound how many values a
read returns.

### Back-Links

An attribute carrying the `X-LINKED-BY` extension is the reverse of a linked one. Its values are the entries that
name this one, derived per read from the same table rather than stored:

```
attributeTypes: ( 1.2.840.113556.1.2.102 NAME 'memberOf' EQUALITY 2.5.13.1
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 NO-USER-MODIFICATION USAGE dSAOperation
  X-LINKED-BY 'member' )
```

The shipped schema declares `memberOf` as the reverse of `member`, so an entry reports the groups holding it. More
than one back-link may reverse the same attribute, which is how a directory can serve two client populations that
know the membership by different names.

A holder counts only when its structural object class allows the attribute it holds the value under. A `groupOfNames`
naming an entry is listed in that entry's `memberOf`. A person holding `member` through `extensibleObject` keeps the
value but is not listed. Operational linked attributes count whatever class the holder has. Strict validation refuses a
change of structural class unless the Relax Rules control is sent. Under Lenient or Off, or with that control, a writer
that replaces an entry's structural class with a group class makes the entry count.

A back-link is operational, so it is returned only when asked for by name or through the `+` shorthand, never under
`*`. That is deliberate: deriving it costs a lookup, and an ordinary search should not pay for one it did not ask for.
It is filterable, so `(memberOf=cn=admins,dc=example,dc=com)` finds the members of a group, and it can be sliced with
the range option like the attribute it reverses.

Writing one is refused with `constraintViolation`, and the server never stores a value for it even on a write it
raised itself.

The server refuses to start when a back-link reverses an attribute that is not itself linked, is itself linked, or is
not declared `NO-USER-MODIFICATION`. Each would leave an attribute nothing can maintain. It also refuses a back-link
onto an attribute of the Name and Optional UID syntax. Its values can name one entry several times under different
UIDs, and the back-link would list that entry once for each.

Membership is direct only. A back-link reports the entries that name this one, not the ones that name those in turn.

Adding or removing a member, or renaming or deleting the group, changes the member's back-link without a change record
for the member. A sync consumer that filters on or selects a back-link should derive it from the attribute it reverses,
or run a full refresh.

**Values are not filtered individually.** An identity that cannot see a group entry can still read that group's DN
from a member's back-link. [Withhold the attribute](Access-Control.md#withholding-an-attribute) itself where that
matters.

## How Many Values an Attribute May Hold

An attribute may hold at most 10,000 values by default, counted across its options (`description` and
`description;lang-en` share one count). A write that would leave it holding more is refused with
`adminLimitExceeded` (11), naming the attribute and the limit.

The cap exists because an ordinary attribute is stored as one serialized value set, which every write decodes and
re-encodes whole. Left unbounded, a single client can make one entry expensive enough to read and write that it
takes the directory with it.

Linked attributes and their back-links are exempt. One value is one row there, an add touches only that row, and a
read is already bounded by `maxLinkedValues`, so the cost the cap protects against does not arise. That is why a
group's `member` is not subject to it at any size.

### Raising or Lowering the Limit

[maxAttributeValues](Configuration.md#maxattributevalues) sets the default for every attribute that declares none of its
own. It is [stored in the directory](Configuration.md#stored-entry-limits).

A single type can override it in either direction with the `X-MAX-VALUES` extension, which wins over the default
wherever it is declared:

```
attributeTypes: ( 1.3.6.1.4.1.99999.1.1 NAME 'auditTrail' EQUALITY 2.5.13.2
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 X-MAX-VALUES '50000' )
```

Zero lifts the cap, both as the configured default and as an extension value. Treat the number as what the server
can survive rather than what is sensible, and raise it knowing the write cost grows with it.

A few things worth knowing:

- It is checked on write, not held as an invariant over stored data, and only for the attributes a write changes. An
  attribute written under a higher limit keeps its values until a write changes it, and lowering the limit refuses
  nothing retroactively.
- It does not apply to the password policy state recorded about a bind, nor to what a replica receives from its
  provider.
- Neither the Relax Rules control nor `Lenient` or `Off` validation waives it. The ceiling is what the storage can
  carry rather than a rule about the data.

## How Large a Value or Entry May Be

For the limits on attributes, values and entries, see
[Attributes Have a Value Ceiling](Conformance.md#attributes-have-a-value-ceiling),
[Attribute Descriptions Length Limits](Conformance.md#attribute-descriptions-length-limits) and
[Value and Entry Size Limits](Conformance.md#value-and-entry-size-limits).

### Raising or Lowering the Limits

[maxValueBytes](Configuration.md#maxvaluebytes) and [maxEntryBytes](Configuration.md#maxentrybytes) set the defaults.
They are [stored in the directory](Configuration.md#stored-entry-limits).

A single type can override the value size in either direction with the `X-MAX-VALUE-BYTES` extension, for a type that
legitimately holds more, such as a certificate revocation list:

```
attributeTypes: ( 2.5.4.39 NAME 'certificateRevocationList'
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.9 X-MAX-VALUE-BYTES '4194304' )
```

A value must still fit in a single request. A cap above the request size limit adds nothing on its own.
Zero lifts either cap, both as the configured default and as an extension value.

Neither the Relax Rules control nor any validation mode waives either cap.

## Operational Attributes

The storage backend automatically populates and maintains server-managed operational attributes on every write.
Clients cannot modify these. They are flagged `NO-USER-MODIFICATION` in the schema and client attempts are rejected
with `constraintViolation`.

**Set on `add`:**

| Attribute | Value |
|---|---|
| `createTimestamp` | Current UTC time (`YYYYMMDDHHmmssZ`). |
| `modifyTimestamp` | Same as `createTimestamp` at add time. |
| `creatorsName` | DN of the bound user, or an empty string for anonymous. |
| `modifiersName` | Same as `creatorsName` at add time. |
| `entryUUID` | Random UUID v4 (RFC 4122). |
| `structuralObjectClass` | Most-specific structural objectClass. Only set when schema validation is enabled. |

**Updated on `modify` and `move`:** `modifyTimestamp` and `modifiersName` are refreshed. All other operational
attributes remain unchanged.

**`hasSubordinates` (dynamic):** Never stored. Injected into search results when requested via the `+` shorthand
or by name. Value is `TRUE` if the entry has at least one direct child, `FALSE` otherwise.

## String Matching and Internationalization (RFC 4518)

String matching rules (`caseIgnoreMatch`, `caseExactMatch`, `caseIgnoreIA5Match`, and their substring/ordering
variants) apply a pragmatic profile of [RFC 4518](https://www.rfc-editor.org/rfc/rfc4518) string preparation before
comparing values:

- **Insignificant whitespace is ignored.** Leading/trailing spaces are trimmed and internal runs collapse to a single
  space, so `cn=John  Smith` matches `cn=John Smith`.
- **Ignorable code points are removed** — soft hyphen, zero-width spaces/joiners, BOM, and variation selectors.
- **Unicode space variants are folded** to a normal space (NBSP, ideographic space, en/em spaces, etc.).

### Optional Unicode normalization

Two further steps run only when the supporting capability is available:

| Step | Provided by | Without it |
|---|---|---|
| NFKC normalization (compatibility forms, composed/decomposed equivalence) | `ext-intl` **or** `symfony/polyfill-intl-normalizer` | Skipped |
| Unicode-aware case folding (e.g. `É` ↔ `é`) | `ext-mbstring` **or** `symfony/polyfill-mbstring` | ASCII-only case folding |

ASCII matching is always identical regardless of the above. For byte-identical matching of **non-ASCII** values across
hosts with differing extensions, install the polyfills (or the extensions) so every host normalizes the same way:

```bash
composer require symfony/polyfill-intl-normalizer symfony/polyfill-mbstring
```

### Notes

- `caseExactMatch` preserves case but still ignores insignificant whitespace and applies NFKC — it is no longer a raw
  byte comparison. `octetStringMatch` (used by binary attributes such as `userPassword`) remains byte-exact.
- Distinguished names are compared with this profile too, case-folded for every RDN value whatever its attribute's
  equality rule. See [DN Values Are Always Case-Folded](Conformance.md#dn-values-are-always-case-folded).
- The Prohibit and Bidirectional steps of RFC 4518 are not implemented.
