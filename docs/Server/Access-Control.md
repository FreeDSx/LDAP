Access Control
================

* [Overview](#overview)
* [Built-In Rules](#built-in-rules)
    * [Administrators](#administrators)
    * [Manager](#manager)
* [Stored Rules](#stored-rules)
    * [Order](#order)
    * [Rights](#rights)
    * [Presets](#presets)
    * [Controls](#controls)
    * [Groups](#groups)
    * [Granted Only by Name](#granted-only-by-name)
* [Common Rules](#common-rules)
    * [Password Changes](#password-changes)
    * [Self-Service Attributes](#self-service-attributes)
    * [Hiding Entries](#hiding-entries)
    * [Withholding an Attribute](#withholding-an-attribute)
    * [Monitoring and the Schema](#monitoring-and-the-schema)
    * [Proxied Authorization](#proxied-authorization)
    * [Subtree Delete](#subtree-delete)
* [Confidential Attributes](#confidential-attributes)

## Overview

Every request is checked against the [stored rules](#stored-rules), then the [built-in rules](#built-in-rules). The
first rule that matches decides.

- A denied request is refused with `insufficientAccessRights`, and the [log](Logging.md) names the rule.
- Entries a client can't search are left out of its results.
- Attributes a client can't read are left out of the entries it gets.

The [manager](#manager) isn't held to any rule. Anyone can bind, use StartTLS and send a Who Am I request.

## Built-In Rules

These always apply. A stored rule can allow more or deny more, except where noted. The names are the ones the log shows.

| Rule                             | Effect                                                                                               |
|----------------------------------|------------------------------------------------------------------------------------------------------|
| `built-in:authenticated-reads`   | Anyone who has bound can search and compare                                                          |
| `built-in:self-password`         | Users can change their own password                                                                  |
| `built-in:administrators`        | [Administrators](#administrators) can do everything but read passwords                               |
| `built-in:administrator-entries` | Only administrators and the manager can add, change, rename or delete an administrator's entry or an administrators' group, or rename or delete a container that holds one. No stored rule changes this |
| `built-in:credential-protection` | No one can read passwords or other [secrets](#confidential-attributes), and only administrators can reset passwords, unlock accounts, assign password policies or change certificate fingerprints |
| `built-in:monitor-access`        | Only administrators can search `cn=monitor`                                                          |
| `built-in:replicas`              | [Registered nodes](Configuration.md#registered-nodes) can sync the directory                         |
| `built-in:server-owned-entries`  | Only the manager can reach `cn=config` and `cn=shared`. No stored rule changes this                  |
| `built-in:no-rule`               | Anything no rule allows is denied                                                                    |

Anonymous clients can read only the root DSE. No rule can hide it.

### Administrators

Administrators are single entries or the members of a group, kept in the directory as the
[access settings](Configuration.md#stored-access-settings). The [initial settings](Configuration.md#initial-settings)
give the first ones:

```php
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;

$options->getInitialSettings()
    ->setAccess(new AccessSettings(
        administrators: ['uid=admin,ou=people,dc=example,dc=com'],
        administratorGroups: ['cn=admins,ou=groups,dc=example,dc=com'],
    ));
```

A group's members are read from its `member` values, nested groups included. With no administrators, only the
[manager](#manager) can reset passwords.

### Manager

The manager is the super-user, the entry `cn=manager,cn=config`. Binding with its DN, by simple bind or SASL, bypasses
access control. The password is always checked against this entry, even with a custom password authenticator. No one
else can act as the manager through proxied authorization or a SASL authorization identity.

The [initial settings](Configuration.md#initial-settings) give the entry its first password. It is stored on the first
start that configures one, and the hash can then be removed from the options. After that the manager changes it with a
modify of its own entry.

The password must be an argon2id, bcrypt or SHA-2 crypt hash that meets the
[minimum hash costs](Configuration.md#passwordconfigsethashlimits). The server refuses to start with any other. Later
changes are held to the same minimums.

```php
// '{ARGON2}' . password_hash('the-password', PASSWORD_ARGON2ID)
$options->getInitialSettings()
    ->setManagerPassword('{ARGON2}$argon2id$v=19$m=65536,t=4,p=1$...');
```

The manager's password policy is `cn=manager,cn=system policies,cn=config`. By default:

- It never locks the manager out, expires the password or forces a change.
- A wrong password is answered after a delay of one second, doubling to at most five. Failures stop counting after five
  minutes. A correct password is never delayed.
- A new password must be at least 15 characters long.

The manager can change the policy with a modify. Its storage scheme can only be `argon2id` or `bcrypt`.

With no password configured, the manager cannot simple bind. To let it bind only by certificate, map a client
certificate to `dn:cn=manager,cn=config` with an `ExternalCredentialMapperInterface` for SASL EXTERNAL. The default
mapper never maps a certificate to an entry in cn=config or cn=shared. Start the server once to store the manager, then
add the [fingerprint](Configuration.md#requirecertificatefingerprint) offline the way a password is recovered below.

To recover a lost password, replay a modify of the manager's `userPassword` offline:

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

This counts as a password reset. It also lifts any lockout or expiry of the old password. If the manager was disabled,
delete `pwdAccountLockedTime` in the same record. With `pwdMustChange` on in its policy, the manager has to change the
password once it binds.

Each server has its own manager. On a read-only replica it can read everything and change the replica's own
configuration entries, its password included. Other writes are referred to the provider. A lost password is recovered
the same way there.

## Stored Rules

The manager adds and changes rules in the directory while the server runs. See
[Stored Access Rules](Configuration.md#stored-access-rules) for the entry a rule is stored as, and
[Common Rules](#common-rules) for examples.

### Order

Stored rules are checked from the lowest `freeDSxRuleOrder` to the highest, and the first that matches decides. Among
rules of the same order, a `deny` is checked before an `allow`.

`anyone` and `authenticated` include the administrators. To exempt them from a `deny`, give them an `allow` with a lower
order.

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
| `control`                                                        | Entries and [controls](#controls)                      |
| `extended`                                                       | Extended operations                                    |

- `search` decides which entries a client sees, and `read` which of their attributes.
- `read` and `filter` are allowed unless a rule denies them. Every other right must be allowed.
- `rename` also needs `modify` of the attribute that names the entry, such as `cn`.
- Moving an entry needs `rename` in both places, `moveOut` where it leaves and `moveIn` where it arrives.
- An `allow` of `rename`, `moveIn` or `moveOut` needs a subtree or every entry.

### Presets

A preset in `freeDSxAccessPreset` stands for a set of rights that go together. A rule holds either rights or presets.
One with presets can only `allow`.

| Preset                      | Allows                                                                                        | Needs       |
|-----------------------------|-----------------------------------------------------------------------------------------------|-------------|
| `manageEntries`             | Every operation, and every attribute that isn't [granted only by name](#granted-only-by-name) | Entries     |
| `passwordReset`             | Changing passwords                                                                            | Entries     |
| `accountStatus`             | [Unlocking, disabling and enabling](Password-Policy.md#locking-and-unlocking-an-account) accounts, and seeing on any entry whether it is locked | Entries |
| `passwordPolicyStateAccess` | Seeing the password policy state of accounts                                                  | Every entry |

`manageEntries` needs a subtree or every entry. `accountStatus` and `passwordPolicyStateAccess` can't be given to `self`
or `anonymous`.

### Controls

These controls need an `allow` of `control`, with the OID in `freeDSxAccessControlOid`:

| Control               | OID                          | Lets a client                                                      |
|-----------------------|------------------------------|--------------------------------------------------------------------|
| Content sync          | `1.3.6.1.4.1.4203.1.9.1.1`   | [Sync](Replication.md#access-control) the entries it can search    |
| Proxied authorization | `2.16.840.1.113730.3.4.18`   | [Act as another user](#proxied-authorization)                      |
| Relax rules           | `1.3.6.1.4.1.4203.666.5.12`  | Write past some [schema checks](Schema.md#validation-mode)         |
| Subtree delete        | `1.2.840.113556.1.4.805`     | [Delete an entry and everything beneath it](#subtree-delete)       |

### Groups

A rule for a group also covers the members of groups nested in it. A change of members applies within 5 seconds.

Change the rules that name a group before deleting or renaming it. Without its group, an `allow` applies to no one and a
`deny` applies to every user.

> [!WARNING]
> Anyone who can change a group's `member` values can take its rights. Keep any group your rules name out of a subtree
> you let others manage.

### Granted Only by Name

- `*` in an `allow` leaves out `pwdReset`, `pwdAccountLockedTime`, `freeDSxPasswordPolicy`,
  `freeDSxCertificateFingerprint` and every [secret attribute](#confidential-attributes), such as `userPassword`.
- An `allow` of every entry leaves out `cn=monitor`.
- A rule reaches a registered node only through `replicas` or `freeDSxSubjectNode`.

## Common Rules

### Password Changes

`modify` of `userPassword` covers a plain modify and the
[Password Modify](General-Usage.md#password-modify-extended-operation) operation. The `passwordReset` preset grants it.

Denying every `modify` also stops users from changing their own password. These rules let contractors modify nothing
else:

```ldif
dn: cn=own password,cn=access,cn=shared
objectClass: freeDSxAccessRule
cn: own password
freeDSxRuleOrder: 10
freeDSxRuleEffect: allow
freeDSxSubjectIdentity: self
freeDSxAccessRight: modify
freeDSxAccessAttribute: userPassword
freeDSxAccessEveryEntry: TRUE

dn: cn=contractors modify nothing,cn=access,cn=shared
objectClass: freeDSxAccessRule
cn: contractors modify nothing
freeDSxRuleOrder: 20
freeDSxRuleEffect: deny
freeDSxSubjectGroup: cn=contractors,ou=groups,dc=example,dc=com
freeDSxAccessRight: modify
freeDSxAccessAttribute: *
freeDSxAccessEveryEntry: TRUE
```

### Self-Service Attributes

Lets users change some attributes of their own entry:

```ldif
dn: cn=own details,cn=access,cn=shared
objectClass: freeDSxAccessRule
cn: own details
freeDSxRuleOrder: 100
freeDSxRuleEffect: allow
freeDSxSubjectIdentity: self
freeDSxAccessRight: modify
freeDSxAccessAttribute: description
freeDSxAccessAttribute: displayName
freeDSxAccessAttribute: jpegPhoto
freeDSxAccessEveryEntry: TRUE
```

Leave out attributes that identify a user or give them rights, such as `uid`, `mail`, `member` and `objectClass`.

> [!WARNING]
> Users can change only their own password by default. Think carefully before you let them change anything else. Even an
> attribute that seems harmless gives a stolen account one more thing to change, and other applications may trust its
> value.

### Hiding Entries

Lets only the finance group and the administrators see a subtree:

```ldif
dn: cn=finance staff,cn=access,cn=shared
objectClass: freeDSxAccessRule
cn: finance staff
freeDSxRuleOrder: 10
freeDSxRuleEffect: allow
freeDSxSubjectGroup: cn=finance,ou=groups,dc=example,dc=com
freeDSxSubjectIdentity: administrators
freeDSxAccessRight: search
freeDSxAccessRight: compare
freeDSxAccessSubtree: ou=finance,dc=example,dc=com

dn: cn=finance is hidden,cn=access,cn=shared
objectClass: freeDSxAccessRule
cn: finance is hidden
freeDSxRuleOrder: 20
freeDSxRuleEffect: deny
freeDSxSubjectIdentity: anyone
freeDSxAccessRight: search
freeDSxAccessRight: compare
freeDSxAccessSubtree: ou=finance,dc=example,dc=com
```

To keep a subtree from a replica, see [Hiding Entries from a Replica](Replication.md#hiding-entries-from-a-replica).

### Withholding an Attribute

Hides an attribute from everyone:

```ldif
dn: cn=employee numbers,cn=access,cn=shared
objectClass: freeDSxAccessRule
cn: employee numbers
freeDSxRuleOrder: 100
freeDSxRuleEffect: deny
freeDSxSubjectIdentity: anyone
freeDSxAccessRight: read
freeDSxAccessAttribute: employeeNumber
freeDSxAccessEveryEntry: TRUE
```

It can't be filtered on either. Only a rule for every entry also stops clients from sorting by it.

### Monitoring and the Schema

Lets everyone who has bound read [cn=monitor](Monitoring.md):

```ldif
dn: cn=open monitoring,cn=access,cn=shared
objectClass: freeDSxAccessRule
cn: open monitoring
freeDSxRuleOrder: 100
freeDSxRuleEffect: allow
freeDSxSubjectIdentity: authenticated
freeDSxAccessRight: search
freeDSxAccessEntry: cn=monitor
```

With [`requireAuthentication`](Configuration.md#requireauthentication) off, the same rule for `anonymous` on
`cn=Subschema` lets anonymous clients read the schema.

### Proxied Authorization

Lets a portal act as any user beneath `ou=people`, administrators included:

```ldif
dn: cn=portal,cn=access,cn=shared
objectClass: freeDSxAccessRule
cn: portal
freeDSxRuleOrder: 100
freeDSxRuleEffect: allow
freeDSxSubjectUser: cn=portal,ou=services,dc=example,dc=com
freeDSxAccessRight: control
freeDSxAccessControlOid: 2.16.840.1.113730.3.4.18
freeDSxAccessSubtree: ou=people,dc=example,dc=com
```

It covers the control and a SASL bind that names an authorization identity. No one can act as the manager, a registered
node, or an account that is disabled or outside its validity window.

### Subtree Delete

Lets a group delete an entry together with everything beneath it:

```ldif
dn: cn=prune people,cn=access,cn=shared
objectClass: freeDSxAccessRule
cn: prune people
freeDSxRuleOrder: 100
freeDSxRuleEffect: allow
freeDSxSubjectGroup: cn=pruners,ou=groups,dc=example,dc=com
freeDSxAccessRight: control
freeDSxAccessControlOid: 1.2.840.113556.1.4.805
freeDSxAccessSubtree: ou=people,dc=example,dc=com
```

The group also needs `delete` of the entry named in the request. The entries beneath it aren't checked.

One request removes at most 25,000 entries. A larger subtree is answered with `adminLimitExceeded`. Send the request
again to continue.

## Confidential Attributes

An attribute the [schema](Schema.md#confidential-attributes) marks `X-CONFIDENTIAL` or `X-SECRET` is hidden from
results, filters and sorting until a rule allows `readConfidential` of it. This includes administrators. Replacing the
values doesn't need that right.

- To show an attribute marked `X-SECRET`, also allow `read` of it in a second rule. `userPassword`, `pwdHistory` and
  `userPKCS12` are marked this way. A `read` rule for a subtree or for `self` doesn't allow filtering on one.
- The [password policy state](Password-Policy.md#operational-attributes) is hidden from everyone but administrators. The
  `passwordPolicyStateAccess` [preset](#presets) shows it to others.

These rules show a secret attribute of your own to a group. To show users only their own value, give the first rule to
`authenticated` and the second to `self`:

```ldif
dn: cn=secret codes,cn=access,cn=shared
objectClass: freeDSxAccessRule
cn: secret codes
freeDSxRuleOrder: 100
freeDSxRuleEffect: allow
freeDSxSubjectGroup: cn=security,ou=groups,dc=example,dc=com
freeDSxAccessRight: readConfidential
freeDSxAccessAttribute: secretCode

dn: cn=read secret codes,cn=access,cn=shared
objectClass: freeDSxAccessRule
cn: read secret codes
freeDSxRuleOrder: 100
freeDSxRuleEffect: allow
freeDSxSubjectGroup: cn=security,ou=groups,dc=example,dc=com
freeDSxAccessRight: read
freeDSxAccessAttribute: secretCode
freeDSxAccessEveryEntry: TRUE
```

A client that can't filter on an attribute of another entry can only
[replace it as a whole](Conformance.md#value-modification-of-an-unreadable-attribute). It can't add or delete values.
