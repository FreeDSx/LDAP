Conformance
===========

* [Registered Identifiers](#registered-identifiers)
    * [OID Arcs](#oid-arcs)
    * [Assigned OIDs](#assigned-oids)
        * [General](#general)
        * [Password Policy](#password-policy)
        * [Limits](#limits)
        * [Authentication](#authentication)
        * [Password Settings](#password-settings)
        * [Administrators](#administrators)
        * [Access Rules](#access-rules)
        * [Registered Nodes](#registered-nodes)
        * [Replication](#replication)
    * [Schema Extensions](#schema-extensions)
* [Deliberate Deviations](#deliberate-deviations)
    * [Group Membership Is Optional](#group-membership-is-optional)
    * [Hexstring RDN Values](#hexstring-rdn-values)
    * [DN Values Are Always Case-Folded](#dn-values-are-always-case-folded)
    * [Range Retrieval Options](#range-retrieval-options)
    * [Matching Without a Declared Rule](#matching-without-a-declared-rule)
    * [Aliases Are Not Dereferenced While Searching](#aliases-are-not-dereferenced-while-searching)
    * [Attribute-Less Extensible Match](#attribute-less-extensible-match)
    * [Unauthenticated Bind Rides on the Anonymous Switch](#unauthenticated-bind-rides-on-the-anonymous-switch)
    * [Value Modification of an Unreadable Attribute](#value-modification-of-an-unreadable-attribute)
    * [The Account Lock Is Writable](#the-account-lock-is-writable)
    * [Attributes Have a Value Ceiling](#attributes-have-a-value-ceiling)
    * [Paging and the Client Size Limit](#paging-and-the-client-size-limit)
    * [Password Policy on Compare](#password-policy-on-compare)
    * [A Locked Account Is Not Reported by Default](#a-locked-account-is-not-reported-by-default)
    * [Replication Sends Full Entries to Nodes](#replication-sends-full-entries-to-nodes)
    * [Virtual List View](#virtual-list-view)
        * [No List State](#no-list-state)
        * [Typedown Compares Only Readable Values](#typedown-compares-only-readable-values)
* [Not Implemented](#not-implemented)

This collects the identifiers the server defines for itself and the places where it departs
from the various RFCs.

# Registered Identifiers

FreeDSx holds IANA Private Enterprise Number 66207, which makes `1.3.6.1.4.1.66207` the arc for
anything we define. Everything else uses the OID assigned by the RFC or draft that defines
it.

## OID Arcs

Each kind of identifier has its own arc, and a new one takes the next number in its arc.

| Arc                       | Holds               | Last used |
|---------------------------|---------------------|-----------|
| `1.3.6.1.4.1.66207`       | FreeDSx             |           |
| `1.3.6.1.4.1.66207.1`     | LDAP                |           |
| `1.3.6.1.4.1.66207.1.1`   | Extended operations | 1         |
| `1.3.6.1.4.1.66207.1.2`   | Attribute types     | 66        |
| `1.3.6.1.4.1.66207.1.3`   | Controls            | 2         |
| `1.3.6.1.4.1.66207.1.4`   | Object classes      | 15        |

## Assigned OIDs

### General

See [Directory Stored Configuration](Configuration.md#directory-stored-configuration),
[Manager](Access-Control.md#manager) and [Subtree Delete](Access-Control.md#subtree-delete).

| OID                        | Name                         | Purpose                                                                          |
|----------------------------|------------------------------|----------------------------------------------------------------------------------|
| `1.3.6.1.4.1.66207.1.4.1`  | `freeDSxServerConfig`        | The object class every `cn=config` and `cn=shared` entry builds on.              |
| `1.3.6.1.4.1.66207.1.2.4`  | `freeDSxConfigSeededSetting` | Names each setting the server has stored in a seeded entry at least once.        |
| `1.3.6.1.4.1.66207.1.4.2`  | `freeDSxManager`             | The manager super-user.                                                          |
| `1.3.6.1.4.1.66207.1.3.1`  | Subtree delete progress      | A response control giving the number of entries a subtree delete removed.        |
| `1.3.6.1.4.1.66207.1.4.15` | `freeDSxSchema`              | The entry holding an [added schema](Schema.md#adding-a-schema).                  |

### Password Policy

See [Password Policy](Password-Policy.md).

| OID                        | Name                           | Purpose                                                                                                                                                                                                               |
|----------------------------|--------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `1.3.6.1.4.1.66207.1.2.1`  | `pwdMaxRecordedFailure`        | How many failure timestamps `pwdFailureTime` retains. `draft-behera-ldap-password-policy-10` purges the list only by `pwdFailureCountInterval` and says nothing about retention. This closes a gap in the RFC.        |
| `1.3.6.1.4.1.66207.1.2.2`  | `pwdAccountUnlockedTime`       | When the account was last unlocked. Failures recorded at or before it no longer count, including those a replica forwards after the unlock.                                                                           |
| `1.3.6.1.4.1.66207.1.2.3`  | `pwdStorageScheme`             | The scheme a password written under the policy is hashed with.                                                                                                                                                        |
| `1.3.6.1.4.1.66207.1.2.37` | `freeDSxPasswordPolicy`        | The password policy assigned to an entry.                                                                                                                                                                             |
| `1.3.6.1.4.1.66207.1.2.38` | `freeDSxPasswordDefaultPolicy` | The password policy of an entry without one of its own.                                                                                                                                                               |

### Limits

See [Stored Search Limits](Configuration.md#stored-search-limits) and
[Stored Entry Limits](Configuration.md#stored-entry-limits).

| OID                        | Name                           | Purpose                                               |
|----------------------------|--------------------------------|-------------------------------------------------------|
| `1.3.6.1.4.1.66207.1.4.3`  | `freeDSxLimits`                | The entry holding the stored limits.                  |
| `1.3.6.1.4.1.66207.1.4.14` | `freeDSxLimitRule`             | The entry holding a [search limit rule](Configuration.md#stored-search-limit-rules). |
| `1.3.6.1.4.1.66207.1.2.5`  | `freeDSxLimitSize`             | The search size limit.                                |
| `1.3.6.1.4.1.66207.1.2.6`  | `freeDSxLimitTime`             | The search time limit.                                |
| `1.3.6.1.4.1.66207.1.2.7`  | `freeDSxLimitPageSize`         | The paged-search page size limit.                     |
| `1.3.6.1.4.1.66207.1.2.8`  | `freeDSxLimitLookthrough`      | The search lookthrough limit.                         |
| `1.3.6.1.4.1.66207.1.2.9`  | `freeDSxLimitPagedLookthrough` | The paged-search lookthrough limit.                   |
| `1.3.6.1.4.1.66207.1.2.10` | `freeDSxLimitVlvLookthrough`   | The VLV search lookthrough limit.                     |
| `1.3.6.1.4.1.66207.1.2.11` | `freeDSxLimitPagingSessions`   | The limit on unfinished paged searches per connection. |
| `1.3.6.1.4.1.66207.1.2.12` | `freeDSxLimitLinkedValues`     | The limit on linked values a read returns.            |
| `1.3.6.1.4.1.66207.1.2.41` | `freeDSxLimitAttributeValues`  | The limit on the values an attribute may hold.        |
| `1.3.6.1.4.1.66207.1.2.42` | `freeDSxLimitValueBytes`       | The limit on the size of a value.                     |
| `1.3.6.1.4.1.66207.1.2.43` | `freeDSxLimitEntryBytes`       | The limit on the size of an entry.                    |

### Authentication

See [Stored Auth Settings](Configuration.md#stored-auth-settings).

| OID                        | Name                             | Purpose                                                                                                 |
|----------------------------|----------------------------------|---------------------------------------------------------------------------------------------------------|
| `1.3.6.1.4.1.66207.1.4.4`  | `freeDSxAuth`                    | The entry holding the stored auth settings.                                                             |
| `1.3.6.1.4.1.66207.1.2.13` | `freeDSxAuthRequired`            | Whether operations other than a bind need an authenticated connection.                                  |
| `1.3.6.1.4.1.66207.1.2.14` | `freeDSxAuthAllowAnonymous`      | Whether an anonymous or unauthenticated bind is accepted.                                               |
| `1.3.6.1.4.1.66207.1.2.15` | `freeDSxAuthConfidentiality`     | Which requests need a protected connection.                                                             |
| `1.3.6.1.4.1.66207.1.2.39` | `freeDSxAuthSaslMechanism`       | A SASL mechanism clients may bind with.                                                                 |
| `1.3.6.1.4.1.66207.1.2.63` | `freeDSxCertificateFingerprint`  | The SHA-256 fingerprint of a certificate that may log in as the entry.                                  |
| `1.3.6.1.4.1.66207.1.2.64` | `freeDSxAuthFingerprintRequired` | Whether a certificate only logs in to an entry that holds its fingerprint.                              |
| `1.3.6.1.4.1.66207.1.2.65` | `freeDSxAuthCertificateMapping`  | Which name in a certificate is matched to which attribute to find its entry.                            |
| `1.3.6.1.4.1.66207.1.4.10` | `freeDSxSasl`                    | The entry holding the SASL settings every server shares.                                                |
| `1.3.6.1.4.1.66207.1.2.33` | `freeDSxScramMockSecret`         | The secret the SCRAM salt of a name without a credential is derived from, which only the server writes. |

### Password Settings

See [Stored Password Settings](Configuration.md#stored-password-settings).

| OID                        | Name                                  | Purpose                                                                      |
|----------------------------|---------------------------------------|------------------------------------------------------------------------------|
| `1.3.6.1.4.1.66207.1.4.5`  | `freeDSxPassword`                     | The entry holding the stored password settings.                              |
| `1.3.6.1.4.1.66207.1.2.16` | `freeDSxPasswordAllowPreHashed`       | Whether any writer may store a pre-hashed `userPassword`.                    |
| `1.3.6.1.4.1.66207.1.2.17` | `freeDSxPasswordReportAccountLock`    | Whether a refused bind reports its reason in the password policy control.    |
| `1.3.6.1.4.1.66207.1.2.18` | `freeDSxPasswordMaxValues`            | How many `userPassword` values an entry may hold.                            |
| `1.3.6.1.4.1.66207.1.2.20` | `freeDSxPasswordLastSuccessPrecision` | How often a successful bind writes `pwdLastSuccess`.                         |

### Administrators

See [Stored Access Settings](Configuration.md#stored-access-settings).

| OID                        | Name                              | Purpose                                       |
|----------------------------|-----------------------------------|-----------------------------------------------|
| `1.3.6.1.4.1.66207.1.4.12` | `freeDSxAccess`                   | The entry holding the stored access settings. |
| `1.3.6.1.4.1.66207.1.2.44` | `freeDSxAccessAdministrator`      | An entry that is an administrator.            |
| `1.3.6.1.4.1.66207.1.2.45` | `freeDSxAccessAdministratorGroup` | A group whose members are administrators.     |

### Access Rules

See [Stored Access Rules](Configuration.md#stored-access-rules).

| OID                        | Name                            | Purpose                                                |
|----------------------------|---------------------------------|--------------------------------------------------------|
| `1.3.6.1.4.1.66207.1.4.13` | `freeDSxAccessRule`             | The entry holding a rule.                              |
| `1.3.6.1.4.1.66207.1.2.47` | `freeDSxRuleOrder`              | Where the rule is checked.                             |
| `1.3.6.1.4.1.66207.1.2.48` | `freeDSxRuleEffect`             | Whether the rule allows or denies.                     |
| `1.3.6.1.4.1.66207.1.2.49` | `freeDSxSubjectIdentity`        | A kind of identity the rule is for.                    |
| `1.3.6.1.4.1.66207.1.2.50` | `freeDSxSubjectUser`            | An entry the rule is for.                              |
| `1.3.6.1.4.1.66207.1.2.51` | `freeDSxSubjectUserSubtree`     | A subtree whose entries the rule is for.               |
| `1.3.6.1.4.1.66207.1.2.52` | `freeDSxSubjectGroup`           | A group whose members the rule is for.                 |
| `1.3.6.1.4.1.66207.1.2.53` | `freeDSxSubjectNode`            | A registered node the rule is for.                     |
| `1.3.6.1.4.1.66207.1.2.54` | `freeDSxSubjectMemberAttribute` | The attribute the groups of the rule list members in.  |
| `1.3.6.1.4.1.66207.1.2.55` | `freeDSxAccessRight`            | A right the rule allows or denies.                     |
| `1.3.6.1.4.1.66207.1.2.56` | `freeDSxAccessEntry`            | An entry the rule covers.                              |
| `1.3.6.1.4.1.66207.1.2.57` | `freeDSxAccessSubtree`          | A subtree the rule covers.                             |
| `1.3.6.1.4.1.66207.1.2.58` | `freeDSxAccessEveryEntry`       | Whether the rule covers every entry.                   |
| `1.3.6.1.4.1.66207.1.2.59` | `freeDSxAccessAttribute`        | An attribute the rule covers.                          |
| `1.3.6.1.4.1.66207.1.2.60` | `freeDSxAccessControlOid`       | A control the rule covers.                             |
| `1.3.6.1.4.1.66207.1.2.61` | `freeDSxAccessExtendedOid`      | An extended operation the rule covers.                 |
| `1.3.6.1.4.1.66207.1.2.62` | `freeDSxAccessPreset`           | A named set of rights the rule allows.                 |

### Registered Nodes

See [Registered Nodes](Configuration.md#registered-nodes), [Credential Policy](Configuration.md#credential-policy) and
[Read-Only Replica](Replication.md#read-only-replica).

| OID                        | Name                            | Purpose                                                                            |
|----------------------------|---------------------------------|------------------------------------------------------------------------------------|
| `1.3.6.1.4.1.66207.1.4.6`  | `freeDSxNode`                   | A server of the replication topology.                                              |
| `1.3.6.1.4.1.66207.1.2.19` | `freeDSxNodeRole`               | Whether a server of the replication topology takes client writes.                  |
| `1.3.6.1.4.1.66207.1.2.27` | `freeDSxCredentialAllowGroup`   | A group whose members a read-only node may hold the credentials of.                |
| `1.3.6.1.4.1.66207.1.2.28` | `freeDSxCredentialAllowSubtree` | A subtree whose entries a read-only node may hold the credentials of.              |
| `1.3.6.1.4.1.66207.1.2.29` | `freeDSxCredentialDenyGroup`    | A group whose members a read-only node never holds the credentials of.             |
| `1.3.6.1.4.1.66207.1.2.30` | `freeDSxCredentialDenySubtree`  | A subtree whose entries a read-only node never holds the credentials of.           |
| `1.3.6.1.4.1.66207.1.2.34` | `freeDSxNodeRotationRequested`  | When the manager asked a node to change its own password, which it may do once.    |
| `1.3.6.1.4.1.66207.1.2.40` | `freeDSxNodeBindMechanism`      | The SASL mechanism a node last bound with, which only the server writes.           |

### Replication

See [Stored Replication Settings](Configuration.md#stored-replication-settings),
[Shared Configuration](Replication.md#shared-configuration),
[Before the First Refresh](Replication.md#before-the-first-refresh) and
[Rotating a Replica's Password](Replication.md#rotating-a-replicas-password).

| OID                        | Name                                 | Purpose                                                                                     |
|----------------------------|--------------------------------------|---------------------------------------------------------------------------------------------|
| `1.3.6.1.4.1.66207.1.1.1`  | Password policy state forward        | An extended operation letting a replica send the bind state it observed to the primary.     |
| `1.3.6.1.4.1.66207.1.3.2`  | Sync schema                          | A request control naming the schema a replica applies the entries of its data sync under.   |
| `1.3.6.1.4.1.66207.1.4.7`  | `freeDSxReplication`                 | The entry holding the stored replication settings.                                          |
| `1.3.6.1.4.1.66207.1.2.21` | `freeDSxReplicationConfidentiality`  | Whether a sync, a password policy forward or a node secret needs a protected connection.    |
| `1.3.6.1.4.1.66207.1.2.22` | `freeDSxReplicationPollInterval`     | How often a provider polls its journal for a persisting sync.                               |
| `1.3.6.1.4.1.66207.1.2.23` | `freeDSxReplicationForwardInterval`  | How often a replica forwards password policy state.                                         |
| `1.3.6.1.4.1.66207.1.2.24` | `freeDSxReplicationRetentionRecords` | How many journal records are kept.                                                          |
| `1.3.6.1.4.1.66207.1.2.25` | `freeDSxReplicationRetentionAge`     | How long journal records are kept.                                                          |
| `1.3.6.1.4.1.66207.1.4.8`  | `freeDSxSyncState`                   | Where a replica stands in its sync of `cn=shared`.                                          |
| `1.3.6.1.4.1.66207.1.2.26` | `freeDSxSyncCookie`                  | The cookie a replica resumes its sync of `cn=shared` from.                                  |
| `1.3.6.1.4.1.66207.1.2.46` | `freeDSxSyncComplete`                | Whether a replica holds a complete copy of `cn=shared`.                                     |
| `1.3.6.1.4.1.66207.1.4.9`  | `freeDSxDataSyncState`               | Where a replica last completed a refresh of its data sync.                                  |
| `1.3.6.1.4.1.66207.1.2.31` | `freeDSxDataSyncBase`                | The base a replica last completed a refresh of its data sync under.                         |
| `1.3.6.1.4.1.66207.1.2.32` | `freeDSxDataSyncFilter`              | The filter a replica last completed a refresh of its data sync under.                       |
| `1.3.6.1.4.1.66207.1.2.66` | `freeDSxDataSyncSchema`              | The schema a replica last completed a refresh of its data sync under.                       |
| `1.3.6.1.4.1.66207.1.4.11` | `freeDSxNodeCredential`              | The entry holding what a replica derives its own password from, which it never shares.      |
| `1.3.6.1.4.1.66207.1.2.35` | `freeDSxNodeCredentialCurrent`       | What a replica derives its password in use from.                                            |
| `1.3.6.1.4.1.66207.1.2.36` | `freeDSxNodeCredentialPending`       | What a replica derives the password it is changing to from.                                 |

## Schema Extensions

The following are FreeDSx specific schema extensions. 

| Extension | Purpose                                                                                                              |
| --- |----------------------------------------------------------------------------------------------------------------------|
| `X-CONFIDENTIAL` | Reading the attribute needs an explicit grant. Without one it is neither returned nor matched by a filter, even one naming a supertype. |
| `X-LINKED` | Values are DNs stored as rows in the link table rather than in the entry itself. This enforces referential integrity. |
| `X-LINKED-BY` | The attribute is the reverse of a linked attribute and is derived from it (as `memberOf` is derived from `member`.   |
| `X-MAX-VALUES` | How many values the attribute may hold across its options. Zero lifts the cap. |
| `X-MAX-VALUE-BYTES` | How many bytes each value of the attribute may take. Zero lifts the cap. |
| `X-SECRET` | `X-CONFIDENTIAL` for a password, a private key or the like. An `allow` only reaches it by name, and the audit log leaves it out. |

[Schema Validation](Schema.md) covers what each one changes in practice.

# Deliberate Deviations

## Group Membership Is Optional

RFC 4519 sections 3.5 and 3.6 put `member` in the MUST list of `groupOfNames` and `uniqueMember` in
the MUST list of `groupOfUniqueNames`. Taken literally a group cannot be created without members,
and removing the last member of a group is a schema violation.

The shipped schema sets both to MAY. This makes an empty group is an ordinary administrative state,
and helps linked attributes work without awkward workarounds.

## Hexstring RDN Values

RFC 4514 section 2.4 allows an attribute value in a DN to be written as `#` followed by the hex
encoding of its BER representation. The server refuses that form with an invalid DN syntax error.

Nothing is known to emit it, and a literal `#` at the start of a value can be written as `\23`
instead, which is what the server produces when it renders one.

## DN Values Are Always Case-Folded

RFC 4517 section 4.2.15 matches two DN components by the equality rule of their attribute type (such that a
`caseExactMatch` naming attribute should compare case-sensitively). One case-insensitive profile is
applied to every component instead.

Two entries whose DNs differ only in case would create distinct entries, and accidental case
differences are far likelier than deliberate ones. Every naming attribute in normal use is
case-insensitive already.

## Range Retrieval Options

RFC 4512 section 2.5 restricts an attribute option to a keystring, which cannot contain `=`. The
range retrieval convention uses `member;range=0-99`, which puts it at odds with the RFC. Range retrieval
is allowed as a way to paginate linked attributes and has existing usage (Active Directory, where this form originated).

Only a linked attribute or a back-link can be ranged A range on any other attribute is refused with
`unwillingToPerform`. See [Range Retrieval](../Client/Range-Retrieval.md) for the client side and [Schema Validation](Schema.md#how-many-values-a-read-returns) for how the window is decided.

## Matching Without a Declared Rule

RFC 4512 section 2.5.1 leaves a type with no EQUALITY or ORDERING rule in its `SUP` chain unmatchable,
and RFC 4511 section 4.5.1.7 makes such an assertion Undefined. RFC 4519 itself defines many core
types that way. Rather than make those unmatchable, equality falls back to a case-insensitive comparison and ordering
to the server's own order.

## Aliases Are Not Dereferenced While Searching

RFC 4511 section 4.5.1.3 has an alias found within a search's scope replaced by the entry. An
alias met while searching is returned as the ordinary entry it is, so `derefInSearching` and the
searching half of `derefAlways` are accepted and then not acted on.

Dereferencing a search base is implemented. And dangling or looping alias' answers
`aliasProblem`.

## Attribute-Less Extensible Match

RFC 4511 section 4.5.1.7.7 has an extensible match that names a matching rule but no attribute type
assert against every attribute supporting that rule. It is refused with `inappropriateMatching`.

An assertion with no attribute cannot be weighed against the ACL and is not safe to use.

## Unauthenticated Bind Rides on the Anonymous Switch

RFC 4513 section 5.1.2 treats a non-empty DN with an empty password as its own mechanism and says
servers SHOULD fail it by default. The default does fail it, since anonymous access is off by default.

What cannot be expressed is refusing an unauthenticated bind while permitting an anonymous one. The DN is inert
for authorization either way and the only real server difference is what's recorded in the audit log.

## Value Modification of an Unreadable Attribute

RFC 4511 section 4.6 answers a modify `add` of a present value with `attributeOrValueExists` and a
`delete` of an absent one with `noSuchAttribute`. Both codes report on matched stored values.

A value-level `add` or `delete` against an unreadable attribute is refused with
`insufficientAccessRights`, which makes those two codes unreachable in that context. A
`replace` is unaffected, since it's an unconditional write.

## The Account Lock Is Writable

Section 5.3.3 of `draft-behera-ldap-password-policy-11` defines `pwdAccountLockedTime` as `NO-USER-MODIFICATION`, yet
says only a password administrator can unlock a permanently locked account. Section 2 leaves who that is to access
control.

The attribute is writable here, and access control decides who may write it: the administrator alone under the secure
default. Deleting it unlocks the account and clears `pwdFailureTime`. A client may set only the permanent value
`000001010000Z`. It disables the account until an administrator deletes it, and a password change leaves it in place.
See [Password Policy](Password-Policy.md#locking-and-unlocking-an-account).

## Attributes Have a Value Ceiling

RFC 4512 places no limits on the number of values a multi-value attribute may hold. An attribute here holds at most
10,000 values by default across its options, and a write beyond that is refused with `adminLimitExceeded`.
`userPassword` holds one value by default, where RFC 4519 sets no limit, and a second is refused with
`constraintViolation`.

Unbound values are not a scalable / sustainable directory configuration. Neither the Relax Rules control nor a lenient
validation policy, nor turning validation off, waives the limit. Linked attributes are exempt.

See [Schema Validation](Schema.md#how-many-values-an-attribute-may-hold) for the configured default and
the `X-MAX-VALUES` if you need to override it.

## Attribute Descriptions Length Limits

RFC 4512 places no limit on the length of an attribute description. A description stored here, its type and options
together, is at most 256 bytes, and a write beyond that is refused with `adminLimitExceeded`. A schema naming a longer
type is refused when it loads.

## Value and Entry Size Limits

RFC 4512 places no limit on the size of a value, and LDAP none on the size of an entry. A value here takes at most
32 KiB by default (`jpegPhoto`, `photo` and `audio` 1 MiB), and an entry at most 8 MiB, linked attributes aside. A write
beyond either is refused with `adminLimitExceeded`, and neither the Relax Rules control nor any validation mode waives
it. A value a filter, a Compare or a VLV target asserts is held to its type's value limit too, and refused the same way.

See [Schema Validation](Schema.md#how-large-a-value-or-entry-may-be) for the configured defaults and the
`X-MAX-VALUE-BYTES` extension if you need to override them.

## Paging and the Client Size Limit

RFC 2696 section 3 says a server SHOULD ignore the paging control when the page size is at least the
client's size limit. `sizeLimit` defaults to 0 meaning unlimited, so applying that literally would
disable paging for every client that sets none.

The size limit bounds each page rather than the whole paged operation. RFC 2696 never states which.

A page can hold fewer entries than the client asked for when the memory it may hold runs out, which RFC 2696 allows.
A page refused with `busy` returns the cookie it was sent, for the client to send again once the server has room,
although RFC 2696 section 3 says both sides should assume the result set is closed after an error.

## Password Policy on Compare

Section 8.1 of `draft-behera-ldap-password-policy-10` counts a failed Compare against the password
attribute toward the failure counter.

However, `userPassword` is confidential in the schema. Comparing it is denied and nothing reaches the policy. This is
also the only place the draft asks for policy on something that is not a bind.

## A Locked Account Is Not Reported by Default

Section 8.1.3.2 of `draft-behera-ldap-password-policy-11` says a failed bind that locks the account "includes the
passwordPolicyResponse ... with the error: accountLocked (1)", and section 8.1.1 lets the server report the same for a
bind to an account already locked.

By default the server reports neither. A locked account answers with the same result code and diagnostic as a wrong
password, since section 12 warns that the error tells a denial of service attacker it has succeeded, and the control is
sent to a client that has not proven its password.
[reportAccountLock](Configuration.md#reportaccountlock) turns the report on.

## Replication Sends Full Entries to Nodes

RFC 3672 section 3 keeps subentries out of a subtree search that carries no subentries control, and a
replication search is a subtree search. They are included anyway, since a replica that cannot see them
cannot reproduce the administrative model it is replicating.

Confidential attributes are replicated to a registered node too, except the password hashes a read-only
node's credential policy withholds. Otherwise only the entry-level visibility gate runs for a node, which is
sent each visible entry whole, as a replica holding partial entries is not a replica. Any other sync identity
is sent what its own search returns.

## Virtual List View

Both deviations are from section 6.1 of `draft-ietf-ldapext-ldapv3-vlv-09`.

### No List State

An invalid context ID "SHALL fail the search operation". The server keeps no list state: it never returns a context ID
and ignores any it receives. Other implementations do not enforce this either.

### Typedown Compares Only Readable Values

A value the identity may not read on an entry compares as absent, the largest value (RFC 2891 section 2.2). A primary
sort key withheld from the identity targets the start of an ascending list and past the end of a descending one.

# Not Implemented

The following RFCs are not current implemented.

* SASL GSSAPI. The server offers PLAIN, CRAM-MD5, EXTERNAL and the SCRAM family.
* SASL DIGEST-MD5, which RFC 6331 moved to Historic. Use the SCRAM family instead.
* The full string preparation algorithm of RFC 4518. Only a subset of the steps runs. See [Schema Validation](Schema.md#string-matching-and-internationalization-rfc-4518).
* Referral entries (RFC 3296 named subordinate references). The `ManageDsaIT` control is accepted but has nothing to
  act on. The `referral` result code is still returned by a read-only replica refusing a write, and by a proxy relaying
  one from its upstream.
* Syntax validation for Guide (RFC 4517 section 3.3.25) and Enhanced Guide (section 3.3.21).
