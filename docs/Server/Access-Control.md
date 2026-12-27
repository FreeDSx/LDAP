Access Control
================

* [Overview](#overview)
* [Default Behavior](#default-behavior)
    * [Administrators](#administrators)
    * [Manager](#manager)
* [Stored Rules](#stored-rules)
    * [Order](#order)
    * [Rights](#rights)
    * [Presets](#presets)
    * [Granted Only by Name](#granted-only-by-name)
* [Rule-Based Access Control](#rule-based-access-control)
    * [Rule Evaluation Order](#rule-evaluation-order)
    * [Default Effect](#default-effect)
    * [Grant Helpers](#grant-helpers)
    * [Server-Generated Entries](#server-generated-entries)
    * [Self-Service Attributes](#self-service-attributes)
* [Subject Reference](#subject-reference)
* [Target Reference](#target-reference)
* [Attribute Rules](#attribute-rules)
    * [Attribute Modify Rules](#attribute-modify-rules)
* [Filter Rules](#filter-rules)
* [Confidential Attributes](#confidential-attributes)
* [Control Rules](#control-rules)
    * [Proxied Authorization](#proxied-authorization)
    * [Subtree Delete](#subtree-delete)
* [Extended Operation Rules](#extended-operation-rules)

## Overview

Access control operates at four levels:

- **Operation level**: Checked before each operation executes. Denial sends `INSUFFICIENT_ACCESS_RIGHTS` to the
  client. Covers the following operations: Search, Add, Modify, Delete, ModifyDn, and Compare.
- **Attribute level**: Checked for each attribute involved in Compare, Add, and Modify operations. Also applied to
  each Search result entry. Disallowed attributes are stripped before the entry is sent. If the entry itself is
  denied at operation level, it is suppressed entirely from results.
- **Control level**: Checked for privileged request controls (Relax Rules, Content Sync, and Subtree Delete). See
  [Control Rules](#control-rules).
- **Extended operation level**: Checked for privileged extended operations. See
  [Extended Operation Rules](#extended-operation-rules).

Rules are bundled in an `AclRules` object configured via `ServerOptions::setAclRules()`. See
[Configuration](Configuration.md). [Stored rules](#stored-rules) are evaluated before them.

Bind, WhoAmI, and StartTLS are handled before access control and are always permitted.

## Default Behavior

With no access control configured, the server applies the default rules (`AclRules::default()`). They configure:

- Anonymous clients are denied.
- Authenticated clients may search and compare.
- An identity may change its own password.
- `userPassword` and `pwdHistory` are restricted from reads and searches.
- [Registered](Configuration.md#registered-nodes) replicas may sync and forward password policy state.

Everything else is left to the administrator, when one is configured. This includes password resets, locking and
unlocking accounts, reading password policy state, and privileged controls and extended operations.

To keep this protection and add your own rules, start from the default and compose on top with
[presets](#grant-helpers) from `RulePresets`. This is the recommended way to extend access control, for example to let
a help desk unlock accounts:

```php
use FreeDSx\Ldap\Server\AccessControl\Preset\RulePresets;

AclRules::default()
    ->with(RulePresets::accountUnlock(Subject::group('cn=helpdesk,ou=groups,dc=example,dc=com')));
```

Rules are evaluated in order and the first match wins, so where a rule goes decides precedence. Each rule goes into the
list of its kind, so one call can add rules of several kinds:

| Method        | Effect                                                                   |
|---------------|--------------------------------------------------------------------------|
| `append()`    | Adds to the end of each list, so existing rules match first.             |
| `prepend()`   | Adds to the front of each list, so the new rules match first.            |
| `replace*()`  | Discards one whole list, such as the operation rules, including the default's. |

`append()` is what you want when composing on `default()`:

```php
$rules = AclRules::default()->append(ControlRule::allow(
    Subject::dn('cn=consumer,dc=example,dc=com'),
    Target::subtree('dc=example,dc=com'),
    Control::OID_SYNC_REQUEST,
));
```

A deny only takes effect if it is matched before anything that would allow the same thing, so use `prepend()` for it:

```php
$rules = $rules->prepend(
    AttributeRule::deny(
        Subject::anyone(),
        Target::any(),
        'employeeNumber',
    )->forRead(),
);
```

`replace*()` drops what the default installed, including the `userPassword` protection, so reach for it only
when you are defining a list from scratch.

Building from `AclRules::fromEmpty()` instead gives a blank policy with no credential protection, so a `userPassword`
rule is then yours to add. Composing on `default()` is the safe choice. To apply just the credential protection to a
policy you build from scratch, use `RulePresets::credentialProtection()`:

```php
AclRules::fromEmpty()
    ->replaceOperationRules(/* your rules */)
    ->with(RulePresets::credentialProtection());
```

### Administrators

The default rules grant the administrators password-reset and privileged-operation rights. They are single entries or the
members of a group, kept in the directory as the [access settings](Configuration.md#stored-access-settings). The
[initial settings](Configuration.md#initial-settings) give the first ones:

```php
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;

$options->getInitialSettings()
    ->setAccess(new AccessSettings(
        administrators: ['uid=admin,ou=people,dc=example,dc=com'],
        administratorGroups: ['cn=admins,ou=groups,dc=example,dc=com'],
    ));
```

A group's members are read from its `member` values, nested groups included. With no administrators, only self-service
password change works. Administrative resets then require the [manager](#manager).

`Subject::administrators()` names them in a rule of your own.

### Manager

The manager is the super-user, the entry `cn=manager,cn=config`. Binding with its DN, by simple bind or SASL, bypasses
access control. The password is always checked against this entry, even with a custom password authenticator. Only a
bind as the manager gets these rights: proxied authorization or a SASL authorization identity naming it is refused.

The [initial settings](Configuration.md#initial-settings) give the entry its first password, stored on the first start
that configures one. From then on the directory owns it, and the manager changes it with a modify of its own entry. The
password must be an argon2id, bcrypt or SHA-2 crypt hash at the
[minimum hash costs](Configuration.md#passwordconfigsethashlimits), or the server refuses to start, and later changes
are held to the same minimums. The hash can be removed from the options once it is stored.

```php
// '{ARGON2}' . password_hash('the-password', PASSWORD_ARGON2ID)
$options->getInitialSettings()
    ->setManagerPassword('{ARGON2}$argon2id$v=19$m=65536,t=4,p=1$...');
```

The manager's password policy is `cn=manager,cn=system policies,cn=config`, seeded so that it never locks the manager
out, expires its password, or forces a change. A wrong password is answered after a delay instead, starting at one
second and doubling to at most five, and failures stop counting after five minutes. A correct password is never
delayed. A new password must be at least 15 characters long. The manager can tune it with a modify, though it stores
only with `argon2id` or `bcrypt`.

With no password configured, the manager cannot simple bind. To let it bind only by certificate, map a client
certificate to `dn:cn=manager,cn=config` with an `ExternalCredentialMapperInterface` for SASL EXTERNAL. The default
mapper never maps a certificate to an entry in cn=config or cn=shared. SASL EXTERNAL needs the PCNTL runner.

To recover a lost password, replay a modify of the manager's `userPassword` offline. The replay is recorded as a reset,
which also lifts any lockout or expiry the old password carried. A manager policy tuned to `pwdMustChange` makes the
manager change the password once it binds, and a permanent disable stays until the record deletes it:

```ldif
dn: cn=manager,cn=config
changetype: modify
replace: userPassword
userPassword: a-new-password
-
```

```php
$server->applyChanges(new FileLdifLoader('/etc/myapp/reset-manager.ldif'));
```

Each server has its own manager, since cn=config is not replicated. On a read-only replica it bypasses access control
for reads and may change the replica's own configuration entries, its password included. Other writes are referred to
the provider. A replica's offline replay may change its configuration entries too, which recovers its manager the same
way.

## Stored Rules

Rules can be [stored in the directory](Configuration.md#stored-access-rules), where the manager adds and changes them
while the server runs.

### Order

Stored rules are checked from the lowest `freeDSxRuleOrder` to the highest, and the first that matches decides. Among
rules of the same order, a `deny` is checked before an `allow`. The rules set in PHP are checked after all of them.

Each change applies on its own. When a change takes several rules, add the new denies first and delete the old ones
last.

### Rights

A rule needs at least one right, or a [preset](#presets), and someone it is for. What else it needs depends on its
rights. Only the rights of one row can share a rule, and one that names attributes can only hold rights that take them:

| Rights                                                           | Need                                                   |
|------------------------------------------------------------------|--------------------------------------------------------|
| `search`, `compare`, `add`, `modify`, `delete`, `rename`, `read` | Entries, and attributes for `add`, `modify` and `read` |
| `moveIn`, `moveOut`                                              | Entries                                                |
| `filter`, `readConfidential`                                     | Attributes, each one named for `readConfidential`      |
| `control`                                                        | Entries and controls                                   |
| `extended`                                                       | Extended operations                                    |

An `allow` of `rename`, `moveIn` or `moveOut` needs a subtree or every entry.

### Presets

A preset in `freeDSxAccessPreset` stands for a set of rights that go together. A rule holds either rights or presets, and
one with presets can only `allow`.

| Preset                      | Allows                                                                                        | Needs       |
|-----------------------------|-----------------------------------------------------------------------------------------------|-------------|
| `manageEntries`             | Every operation, and every attribute that isn't [granted only by name](#granted-only-by-name) | Entries     |
| `passwordReset`             | Changing passwords                                                                            | Entries     |
| `accountStatus`             | [Unlocking, disabling and enabling](Password-Policy.md#locking-and-unlocking-an-account) accounts, and seeing on any entry whether it is locked | Entries |
| `passwordPolicyStateAccess` | Seeing the password policy state of accounts                                                  | Every entry |

`manageEntries` needs a subtree or every entry. `accountStatus` and `passwordPolicyStateAccess` can't be given to `self`
or `anonymous`.

### Granted Only by Name

- `*` in an `allow` leaves out `userPassword`, `pwdHistory`, `pwdReset`, `pwdAccountLockedTime` and
  `freeDSxPasswordPolicy`.
- An `allow` of every entry leaves out `cn=monitor`.
- A password or account status grant doesn't reach an [administrator's](#administrators) entry, unless the rule covers
  it with `freeDSxAccessEntry` or is for `administrators` or `self`.
- A rule reaches a registered node only through `replicas` or `freeDSxSubjectNode`.

## Rule-Based Access Control

Bundle operation, attribute, and control rules in an `AclRules` object and set it on `ServerOptions`. Rules are
evaluated in definition order (first match wins). If no rule matches, a configurable default effect applies (deny by
default). `AclRules` is immutable; every setter is variadic and returns a new instance.

```php
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;

$server = new LdapServer(
    (new ServerOptions(DatabaseConfig::forSqlite(
        '/var/lib/myapp/ldap.sqlite',
        ['dc=example,dc=com'],
    )))
        ->setAclRules(
            AclRules::fromEmpty()
                ->replaceOperationRules(
                    // Admin group can do anything.
                    OperationRule::allow(
                        Subject::group('cn=admins,dc=example,dc=com'),
                    ),
                    // Authenticated users can search and compare.
                    OperationRule::allow(
                        Subject::authenticated(),
                        Target::any(),
                        OperationType::Search,
                        OperationType::Compare,
                    ),
                    // Users can modify their own entry.
                    OperationRule::allow(
                        Subject::self(),
                        Target::any(),
                        OperationType::Modify,
                    ),
                    // Deny everything else.
                    OperationRule::deny(Subject::anyone()),
                )
                ->replaceAttributeRules(
                    // Users can see their own userPassword.
                    AttributeRule::allow(
                        Subject::self(),
                        Target::any(),
                        'userPassword',
                    ),
                    // Hide userPassword from everyone else.
                    AttributeRule::deny(
                        Subject::anyone(),
                        Target::any(),
                        'userPassword',
                    ),
                ),
        )
);
```

### Rule Evaluation Order

Rules are evaluated in definition order. For each rule:

| Check          | Passes when…                                                           | On fail                                                             |
|----------------|------------------------------------------------------------------------|---------------------------------------------------------------------|
| Operation type | Rule has no operations listed, **or** current operation is in the list | Skip to next rule                                                   |
| Target DN      | Target matcher returns true for the entry DN                           | Skip to next rule                                                   |
| Subject        | Subject matcher returns true for the bound user                        | Skip to next rule                                                   |
| Effect         | Always reached once the checks above pass                              | `Allow` → permit; `Deny` → reject with `INSUFFICIENT_ACCESS_RIGHTS` |

If no rule matches, the [default effect](#default-effect) is applied.

For attribute rules the same logic applies per attribute, but the fallback differs by direction. An attribute write
that matches no rule is denied. An attribute read that matches no rule is kept.

A Modify is decided per attribute it changes, so an [attribute modify rule](#attribute-modify-rules) among the
operation rules decides only the attributes it names, and the rules after it decide the rest.

### Default Effect

The defaults are fixed rather than configurable:

- Operations that match no rule are denied.
- Attribute writes that match no rule are denied.
- Attribute reads that match no rule are allowed, so a search still returns attributes you wrote no rule for.
- Filter rules that match no rule are allowed, so any attribute may be named in a filter unless one denies it.
- Controls and extended operations that match no rule are denied, so privileged controls are off unless granted.
- Relocations that match no rule are denied. Moving an entry between containers needs a grant.

Because writes are denied by default, granting an operation is not enough on its own. A rule that allows `Add` or
`Modify` still needs a matching attribute rule for the attributes being written, otherwise the operation is
allowed and then every attribute in it is refused.

```php
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;

OperationRule::allow(
    Subject::group('cn=admins,dc=example,dc=com'),
),
// Without this the operation above is permitted but writes no attributes.
AttributeRule::allow(
    Subject::group('cn=admins,dc=example,dc=com'),
    Target::any(),
)->forWrite(),
```

`RulePresets::fullAccess()` writes that pair for you. See [Grant Helpers](#grant-helpers).

### Grant Helpers

Presets bundle grants that are awkward to spell out rule by rule. `RulePresets` builds each one, and `AclRules::with()`
applies them in order. They add to the current rules rather than replacing them, so they compose on `default()`
or on a policy built from `fromEmpty()`.

| Preset                                                    | Grants                                                                            |
|-----------------------------------------------------------|-----------------------------------------------------------------------------------|
| `fullAccess($subject, $target = new AnyTargetMatcher())`  | Every operation, every attribute write, and relocation over the target            |
| `selfServiceWrites($attributes = RulePresets::SELF_WRITABLE_ATTRIBUTES)` | Modify of the given attributes on an identity's own entry |
| `credentialProtection()` | The `userPassword`, `pwdAccountLockedTime`, `freeDSxPasswordPolicy` and `pwdHistory` rules, Modify of an identity's own password, plus Modify of any password, privileged controls, extended operations and the password policy state for the administrator |
| `replicaGrants($replica = Subject::replicaNodes(), $target = new AnyTargetMatcher())` | Search of the target, the content-sync control, the ppolicy-forward extended operation, and the policy-state writes that forward needs |
| `passwordPolicyStateAccess($subject)`                     | Reading the password policy state attributes, alongside any grant already made    |
| `accountUnlock($subject, $target = new AnyTargetMatcher())` | Locking and unlocking the accounts in the target by a Modify of the lock alone, and reading `pwdAccountLockedTime` on any entry |
| `withheldAttributes($subject, $attribute, ...$attributes)` | Withholding the attributes from the subject in reads, filters and sort keys (see [Attribute Rules](#attribute-rules)) |
| `monitorAccess($subject)`, `subschemaAccess($subject)`    | Searches of a server-generated entry (see [Server-Generated Entries](#server-generated-entries)) |

`AclRules::default()` is built from `fullAccess()` for the administrator, `monitorAccess()`,
`credentialProtection()` and `replicaGrants()`. `fullAccess()` is what it applies to each
[administrator](#administrators), so reaching for it directly is how you grant a second identity the same rights.

It covers operations, attribute writes, and [relocation](#relocation-rules) only. Controls, extended operations, and
confidential attributes are gated separately, which is why an administrator gets those from
`credentialProtection()` rather than from this preset. An identity granted full access still needs a
[control rule](#control-rules) to delete a whole subtree, and `passwordPolicyStateAccess()` to read the password
policy state. It cannot write `pwdAccountLockedTime` or `freeDSxPasswordPolicy`. The credential protection keeps those
for the administrator, and `accountUnlock()` grants the lock to others.

```php
// A provisioning account with full rights over one subtree.
AclRules::default()
    ->with(RulePresets::fullAccess(
        Subject::dn('cn=provisioning,dc=example,dc=com'),
        Target::subtree('ou=people,dc=example,dc=com'),
    ));
```

Rule order still applies. Grants append, so a grant added this way is reached only after the rules already in the
set. A `deny` sitting earlier continues to win.

`credentialProtection()`, `withheldAttributes()`, `monitorAccess()` and `subschemaAccess()` put their rules first, as do
the `pwdAccountLockedTime` writes of `replicaGrants()` and `accountUnlock()`. Apply those two after the credential
protection.

### Server-Generated Entries

Three entries are generated by the server rather than read from storage, and each has its own default:

| Entry | Default | How to change it |
|---|---|---|
| Root DSE (base `""`) | readable by anyone, including anonymous | not deniable, see below |
| Subschema (`cn=Subschema`) | any authenticated identity | `RulePresets::subschemaAccess()` |
| `cn=monitor` | the administrators only | `RulePresets::monitorAccess()` |

`cn=monitor` is restricted by default because it exposes connection counts, operation counts, traffic
volume, the host name and uptime. To open it to every authenticated identity:

```php
AclRules::default()
    ->with(RulePresets::monitorAccess(Subject::authenticated()));
```

The subschema entry is opened the same way:

```php
$options->setAclRules(
    $options->getAclRules()->with(RulePresets::subschemaAccess(Subject::anyone())),
);
```

These three names are reserved. No client write may target them.

The Root DSE is never gated. RFC 4513 section 5.2.1.5 has servers let all clients, "even those with an
anonymous authorization", read `supportedSASLMechanisms` before authenticating, and comparing that list
before and after a SASL exchange is how a client detects a downgrade attack. No rule can deny the entry.

Individual attributes on it are still subject to read rules, so a deployment that wants to reduce
fingerprinting can name them:

```php
AttributeRule::deny(
    Subject::anonymous(),
    Target::dn(''),
    'vendorName',
    'vendorVersion',
)->forRead()
```

Do not deny `supportedSaslMechanisms` this way. It is permitted, but it breaks the discovery the RFC
asks servers to support.

### Self-Service Attributes

The default lets an identity change only its own password. To also let it change a small set of personal
attributes on its own entry, listed in `RulePresets::SELF_WRITABLE_ATTRIBUTES`, add `RulePresets::selfServiceWrites()`. Attributes
carrying authorization, identity, or account recovery are left out of that set, because self-service on those is a route
to privilege escalation or account takeover.

Pass a list to change the set. Spread the constant to keep the shipped set and add to it.

```php
// The shipped set.
AclRules::default()
    ->with(RulePresets::selfServiceWrites());

// The shipped set, plus one more.
AclRules::default()
    ->with(RulePresets::selfServiceWrites([...RulePresets::SELF_WRITABLE_ATTRIBUTES, 'preferredLanguage']));
```

Widen the set with care. Granting `member` lets an identity add itself to a group, and granting `objectClass` lets it
change which attributes its own entry may hold. Granting `memberOf` does nothing, since a back-link is derived rather
than stored and no identity may write one.

## Subject Reference

Use the `Subject` factory to build subject matchers.

| Factory method                                                                                       | Matches                                                               |
|------------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------|
| `Subject::anyone()`                                                                                  | Every client (including anonymous)                                    |
| `Subject::anonymous()`                                                                               | Anonymous (unbound) clients only                                      |
| `Subject::authenticated()`                                                                           | Any successfully bound client                                         |
| `Subject::self()`                                                                                    | A client whose bound DN equals the target entry DN (case-insensitive) |
| `Subject::dn(string $dn)`                                                                            | A client bound as the specific DN (case-insensitive)                  |
| `Subject::dnSubtree(string $dn)`                                                                     | A client whose bound DN is within the given subtree                   |
| `Subject::group(string $groupDn, string $memberAttribute = 'member', int $cacheTtl = 5)`             | A member of the group, directly or through any group nested in it     |
| `Subject::administrators()`                                                                          | The stored [administrators](#administrators)                          |
| `Subject::replicaNodes()`                                                                            | Any [registered](Configuration.md#registered-nodes) read-only node    |
| `Subject::node(string $id)`                                                                          | The registered node with the given id (case-insensitive)              |
| `Subject::callback(Closure $fn)`                                                                     | Delegates to `fn(TokenInterface $token, Dn $targetDn): bool`          |

A registered node is matched only by `replicaNodes()`, `node()` or a callback. No other subject covers it, not even
`anyone()`, and naming its DN is refused.

**Group membership caching**: `Subject::group()` re-reads the group entry at most once per `$cacheTtl` seconds
(default: 5, or 0 to read every time). Membership is checked for every entry a search returns, so reading it each
time would mean one backend read per entry.

The cache lifetime is also the revocation window: removing someone from a group takes effect within `$cacheTtl`
seconds rather than immediately.

**Nested groups**: Membership is followed upward through `memberOf`, which lists only holders whose structural class
allows the member attribute (see [Back-Links](Schema.md#back-links)).

**Group rename**: If a referenced group entry is renamed or deleted, the rule fails closed (access denied). Protect
ACL group entries with their own rules to prevent unauthorized `ModifyDn` on them:

```php
// Prevent non-admins from renaming entries under ou=groups.
OperationRule::deny(
    Subject::authenticated(),
    Target::subtree('ou=groups,dc=example,dc=com'),
    OperationType::ModifyDn,
),
```

## Target Reference

Use the `Target` factory to build target matchers.

| Factory method                | Matches                                 |
|-------------------------------|-----------------------------------------|
| `Target::any()`               | Every entry DN                          |
| `Target::dn(string $dn)`      | The specific DN only (case-insensitive) |
| `Target::subtree(string $dn)` | The given DN and all entries beneath it |

## Attribute Rules

`AttributeRule` follows the same subject/target/first-match-wins structure as operation rules. An empty attribute list
matches all attributes.

Attribute rules are enforced in three places:

- **Search**: denied attributes are stripped from each result entry before it is sent. If the bound user is denied
  the Search operation on an entry's DN, the entry is suppressed entirely (not sent at all).
- **Compare**: a Compare request is rejected if the bound user is denied access to the compared attribute.
- **Add / Modify**: the request is rejected if the bound user is denied access to any attribute being written.

A read deny strips the value, but does not stop the attribute being named in a filter or a server-side sort key. To
stop all three on every entry, `RulePresets::withheldAttributes()` pairs the read deny with a
[Filter Rule](#filter-rules): `->with(RulePresets::withheldAttributes(Subject::anonymous(), 'mail'))`. Like a filter
rule, it takes no target. Marking the attribute
[confidential](#confidential-attributes) also stops all three.

```php
AclRules::fromEmpty()->replaceAttributeRules(
    // Only admins can see or write userPassword.
    AttributeRule::allow(
        Subject::group('cn=admins,dc=example,dc=com'),
        Target::any(),
        'userPassword',
    ),
    AttributeRule::deny(
        Subject::anyone(),
        Target::any(),
        'userPassword',
    ),
    // Strip all attributes from ou=internal entries for non-admins (only DN returned).
    AttributeRule::deny(
        Subject::authenticated(),
        Target::subtree('ou=internal,dc=example,dc=com'),
    ),
)
```

### Attribute Modify Rules

An `OperationRule` allowing `Modify` lets the identity change any attribute its attribute rules allow on the entry. An
`AttributeModifyRule` grants or denies the Modify only for the attributes it names. It sits in the same ordered list as
the operation rules, and each attribute a Modify changes is decided by the first rule that covers it. It must name at
least one attribute. The attribute rules still have to allow each write.

```php
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeModifyRule;

AclRules::fromEmpty()
    ->replaceOperationRules(
        // A help desk may change only a user's phone number, even where its attribute rules allow more.
        AttributeModifyRule::allow(
            Subject::group('cn=helpdesk,dc=example,dc=com'),
            Target::subtree('ou=people,dc=example,dc=com'),
            'telephoneNumber',
        ),
    )
    ->replaceAttributeRules(
        AttributeRule::allow(
            Subject::group('cn=helpdesk,dc=example,dc=com'),
            Target::subtree('ou=people,dc=example,dc=com'),
        )->forWrite(),
    )
```

The self grants of `RulePresets::credentialProtection()` and `selfServiceWrites()`, and the grant of
`accountUnlock()`, are attribute modify rules, so a broader attribute rule never reaches an entry through them.

### Password Changes

A password is changed by a Modify of `userPassword` or by the
[Password Modify](General-Usage.md#password-modify-extended-operation) operation. The rules for a Modify of `userPassword`
decide both.

Denying an identity every Modify also stops it changing its own password, even one it must change after a reset. Put an
allow ahead of the deny to keep that:

```php
$rules = AclRules::default()->prepend(
    AttributeModifyRule::allow(
        Subject::self(),
        Target::any(),
        'userPassword',
    ),
    OperationRule::deny(
        Subject::group('cn=contractors,dc=example,dc=com'),
        Target::any(),
        OperationType::Modify,
    ),
);
```

## Filter Rules

`FilterAccessRule` gates which attributes an identity may name in a search filter. Filtering is allowed by default, so
nothing changes until a rule denies it.

Unlike the other rules this carries no target. A filter is answered before a search runs, when no entry is in hand, so
it can only depend on the subject. A subject that needs an entry, such as `Subject::self()`, is refused.

```php
$rules = AclRules::default()->prepend(
    FilterAccessRule::deny(
        Subject::anyone(),
        'telephoneNumber',
    ),
);
```

A denied assertion is folded away before the query runs, so the attribute behaves as though it is not present:

```
(telephoneNumber=555-0100)                -> no entries
(!(telephoneNumber=555-0100))             -> every entry, whatever the guess
(|(cn=bob)(telephoneNumber=555-0100))     -> the cn=bob match, the other branch drops
```

The search itself still runs as usual. Its base must exist and its controls still apply.

An assertion on a supertype is folded away too while any of its subtypes is denied, since it would read that subtype's
values. Once `sn` is denied, `(name=bob)` matches nothing, even for an entry whose `cn` is bob.

This is what stops a value being recovered a guess at a time. Reads are unaffected: denying the filter does not strip
the value, and denying the read does not stop the filter. Pair the two, or use `RulePresets::withheldAttributes()`, to get both. A
value-level modify on a filter-denied attribute is gated the same way; see [Value-Level Modify](#value-level-modify).

An extensible match that names no attribute type is refused with `inappropriateMatching`, since it asserts against
every attribute at once and it's not possible to make attribute level ACL decisions against it.

`entryDN`, `subschemaSubentry` and `hasSubordinates` are derived per read rather than stored. A read rule strips
them from a result but does not stop a filter matching on them. `hasSubordinates` is the one worth thinking about: it
reports whether an entry has children (including children the identity may not be able to see). Deny it with a filter
rule if that matters to you.

## Confidential Attributes

An attribute the schema marks `X-CONFIDENTIAL` is withheld from anyone without an explicit grant, both in results and
in search filters. `userPassword` and `pwdHistory` ship this way. Out of the box `userPassword` is writable by its owner
and readable by no one, and `pwdHistory` is readable by no one.

The password policy state attributes ship confidential too. The default grants them to the administrator and to
no one else, the entry's owner included. A client that requests the password policy response control on bind learns
whether it must change its password, how many grace logins remain, and, within `pwdExpireWarning`, when the password
expires. It learns that the account is locked only with
[reportAccountLock](Configuration.md#reportaccountlock). To let another group read
the state attributes as well:

```php
AclRules::default()
    ->with(RulePresets::passwordPolicyStateAccess(Subject::group('cn=helpdesk,dc=example,dc=com')))
```

A withheld attribute behaves as though it is not present on the entry. Filtering on one matches nothing, and it never
appears in a result:

```
(userPassword=x)                -> no entries
(&(cn=alice)(userPassword=x))   -> no entries
(|(cn=alice)(userPassword=x))   -> the cn=alice branch still matches
```

A filter on one of its supertypes matches nothing too, since that filter would also read the withheld values.

Access is granted with a subject-only rule:

```php
AclRules::fromEmpty()->replaceConfidentialAccess(
    // Named attributes, or ConfidentialAccessRule::allowAny() for every confidential attribute.
    ConfidentialAccessRule::allow(
        Subject::group('cn=admins,dc=example,dc=com'),
        'userPassword',
    ),
)
```

Mark your own attributes confidential with the extension:

```php
new AttributeType(
    '1.3.6.1.4.1.99999.1.1',
    ['secretCode'],
    equalityOid: MatchingRuleOid::OID_CASE_EXACT_MATCH,
    syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
    extensions: [AttributeType::EXTENSION_CONFIDENTIAL => [AttributeType::EXTENSION_ENABLED_VALUE]],
)
```

Four things to keep in mind:

- A grant is required in addition to read access. A permissive `AttributeRule` cannot re-expose a confidential
  attribute.
- Administrators are locked out too until granted. Only the [manager](#manager) bypasses this.
- Setting the value is unaffected. A whole-attribute replace overwrites unconditionally, so an owner can still set
  `userPassword` while unable to read it.
- A custom schema must carry the extension. Supplying your own `userPassword` definition through
  a schema source without it silently drops the protection.

### Value-Level Modify

A modify that names a specific value, an `add` or a `delete` of one value, is answered from the entry's current values:
adding a value already present, or deleting one that is absent, fails with its own result code. That lets an identity
that may write but not read an attribute confirm a value one guess at a time. Deleting the whole attribute is the same,
revealing whether any value is present at all.

So on an attribute withheld from filters, whether by `X-CONFIDENTIAL` or a [Filter Rule](#filter-rules), a value-level
`add` or `delete` of another entry is refused with `insufficientAccessRights`. Use a whole-attribute replace, which
overwrites unconditionally and reveals nothing about the prior value; a replace with no values still removes the
attribute. The identity's own entry is exempt, so a self password change that supplies the old value (delete the old,
add the new) still works.

A registered node's content sync is not affected. A replica bound as its node receives confidential attributes without
a grant for them, except the password hashes a read-only node's [credential policy](Replication.md#credential-policy)
withholds. No grant gives a read-only node `userPassword` or `pwdHistory` outside its sync. Any other sync identity
needs the grant, as for a search.
See [Replication](Replication.md#access-control).

## Control Rules

Privileged request controls are gated per identity with `ControlRule`s (same subject/target/first-match-wins structure,
keyed on control OID; empty OID list matches all). They are **denied by default**. A control does nothing unless a
rule grants it.

The gated controls are:

* **Relax Rules control** (`Control::OID_RELAX_RULES`). See [Schema Validation](Schema.md#validation-mode).
* **Subtree Delete control** (`Control::OID_SUBTREE_DELETE`). See [Subtree Delete](#subtree-delete).
* **Content Sync control** (`Control::OID_SYNC_REQUEST`). See [Replication](Replication.md#access-control).
* **Proxied Authorization control** (`Control::OID_PROXY_AUTHORIZATION`). See
  [Proxied Authorization](#proxied-authorization).

The set is fixed. Each of these controls conveys authority that no other rule covers.

```php
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;

// Only the admin group may relax schema constraints, and only under ou=migrate.
AclRules::fromEmpty()->replaceControlRules(
    ControlRule::allow(
        Subject::group('cn=admins,dc=example,dc=com'),
        Target::subtree('ou=migrate,dc=example,dc=com'),
        Control::OID_RELAX_RULES,
    ),
);
```

A client attaches the control with `Controls::relaxRules()`, e.g. `$client->create($entry, Controls::relaxRules())`.

### Proxied Authorization

A rule granting the Proxied Authorization control lets its subject act as any identity its target matches. The same
grant lets a SASL bind name an authorization identity.

```php
// The portal service may act as anyone under ou=people.
$rules->append(ControlRule::allow(
    Subject::dn('cn=portal,ou=services,dc=example,dc=com'),
    Target::subtree('ou=people,dc=example,dc=com'),
    Control::OID_PROXY_AUTHORIZATION,
));
```

A client attaches it via `Controls::proxyAuthorization(AuthzId::fromString('dn:...'))`.

No identity may act as the manager, a node, or an account that is disabled or outside its validity window. A refused
request is answered with `authorizationDenied` (123), and a refused SASL bind with `invalidCredentials` (49). A session
or persist acting as another identity ends once the grant no longer covers it.

### Subtree Delete

A delete with the subtree delete control removes the entry and everything beneath it. It needs `Delete` on the
entry named, plus a control rule granting the subtree delete control on that entry. Nothing beneath it is checked
separately.

```php
// The pruners group may delete whole subtrees under ou=people.
$rules->append(ControlRule::allow(
    Subject::group('cn=pruners,dc=example,dc=com'),
    Target::subtree('ou=people,dc=example,dc=com'),
    Control::OID_SUBTREE_DELETE,
));
```

A client attaches it via `Controls::subtreeDelete()`, e.g. `$client->send(Operations::delete($dn), Controls::subtreeDelete())`.

One request removes at most 25,000 entries. A larger subtree is answered with `adminLimitExceeded` (11) and the entry
named is kept. Send the same request again to continue where it stopped.

A response to a subtree delete that removed entries carries a `SubtreeDeleteProgressControl` with the number removed.

## Relocation Rules

`RelocationRule`s gate whether entries may leave or arrive in a container. This is a separate question from whether an
entry may be renamed, which the `ModifyDn` operation controls.

Two things make these rules different:

- The target matches the container, not the entry being moved. For `RelocationAccess::Out` it is tested against the
  entry's current parent, for `RelocationAccess::In` against the new parent. A rule with no direction covers both.
- They are only consulted when a move changes the parent. Renaming an entry in place never reaches them. You can
  pin a container shut without preventing renames inside it.

They are denied by default, so an identity granted `ModifyDn` also needs a relocation grant before it can move entries
between containers. `RulePresets::fullAccess()` includes one.

```php
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationAccess;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationRule;

AclRules::default()->append(
    // Nothing may be moved out of ou=protected, though entries there may still be renamed in place.
    RelocationRule::deny(
        Subject::authenticated(),
        Target::subtree('ou=protected,dc=example,dc=com'),
        RelocationAccess::Out,
    ),
    // Everything else stays movable for this identity.
    RelocationRule::allow(
        Subject::group('cn=admins,dc=example,dc=com'),
    ),
);
```

Order matters: the deny is listed first so it matches before the grant.

## Extended Operation Rules

Privileged extended operations are gated per identity with `ExtendedOperationRule`s, keyed on the request OID (empty OID
list matches all). They are denied by default. The set of gated OIDs is fixed.

```php
use FreeDSx\Ldap\Server\AccessControl\Rule\ExtendedOperationRule;

AclRules::fromEmpty()->replaceExtendedOperationRules(
    ExtendedOperationRule::allow(
        Subject::group('cn=admins,ou=groups,dc=example,dc=com'),
        '1.3.6.1.4.1....',
    ),
);
```
