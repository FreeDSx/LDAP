Password Policy
================

* [Overview](#overview)
* [The Default Policy](#the-default-policy)
    * [Choosing Another Default](#choosing-another-default)
* [Defining a Policy](#defining-a-policy)
    * [In PHP](#in-php)
    * [In the Directory](#in-the-directory)
    * [Policy Resolution Order](#policy-resolution-order)
* [Enforced Behaviours](#enforced-behaviours)
    * [Quality](#quality)
    * [History](#history)
    * [Minimum Age](#minimum-age)
    * [Safe Modify](#safe-modify)
    * [Self-Service Changes](#self-service-changes)
    * [Expiration, Warnings, and Grace Logins](#expiration-warnings-and-grace-logins)
    * [Account Lockout](#account-lockout)
    * [Idle Lockout](#idle-lockout)
    * [Change After Reset](#change-after-reset)
    * [Validity Window](#validity-window)
* [Custom Quality Checker](#custom-quality-checker)
* [Client Side](#client-side)
* [Operational Attributes](#operational-attributes)
* [Not Yet Enforced / Limitations](#not-yet-enforced--limitations)

## Overview

The server implements the password policy described in `draft-behera-ldap-password-policy-10`. It enforces policy
across four paths:

- **Simple bind** — account lockout, expiration, grace logins, the validity window, and the change-after-reset flag.
- **SASL bind** — the same bind-time checks, applied once the identity is resolved.
- **RFC 3062 Password Modify** — quality, history, minimum age, safe-modify, and self-service rules on the new password.
- **Plain `ldapmodify` of `userPassword`** — the same change-time rules as the Password Modify extended operation.

An administrator's [disable](#locking-and-unlocking-an-account) and the [validity window](#validity-window) apply to
every account, whether or not a policy governs it.

## The Default Policy

Every account without a policy of its own is held to the default policy. It requires a password of at least 12
characters and answers a wrong one after two seconds. It does not lock accounts, expire passwords or keep a history.

The first start stores it as `cn=default,cn=password policies,cn=shared`. From then on the directory owns it, and the
[manager](Access-Control.md#manager) changes it with a modify, which applies at once:

```ldif
dn: cn=default,cn=password policies,cn=shared
changetype: modify
replace: pwdMinLength
pwdMinLength: 8
-
```

This one also locks an account for five minutes after 20 failures:

```ldif
dn: cn=default,cn=password policies,cn=shared
changetype: modify
replace: pwdLockout
pwdLockout: TRUE
-
replace: pwdMaxFailure
pwdMaxFailure: 20
-
replace: pwdLockoutDuration
pwdLockoutDuration: 300
-
```

To have the first start store another policy, set it in the [initial settings](Configuration.md#initial-settings).
`PasswordPolicy::standard()` takes any of the [rules](#in-php) and keeps the values above for whatever they leave out:

```php
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Server\Config\InitialSettings;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordQualityRules;

$policy = PasswordPolicy::standard(
    quality: new PasswordQualityRules(minLength: 8),
    lockout: new PasswordLockoutRules(
        enabled: true,
        duration: 300,
        maxFailure: 20,
    ),
);

$initialSettings = (new InitialSettings())
    ->setPasswordPolicy($policy);

$options = new ServerOptions(
    $databaseConfig,
    initialSettings: $initialSettings,
);
```

To start from no limits instead, build a [`PasswordPolicy`](#in-php) of your own.

`setPasswordPolicy(null)` stores no default, but a later start without it then stores one. To stay without a default,
clear it in the directory instead:

```ldif
dn: cn=password,cn=shared
changetype: modify
replace: freeDSxPasswordDefaultPolicy
-
```

### Choosing Another Default

`freeDSxPasswordDefaultPolicy` on `cn=password,cn=shared` names the default. The manager can add policies directly
beneath `cn=password policies,cn=shared` and name one of them there. The policy it names cannot be deleted. If it cannot
be read, the server logs `ldap.password_policy.unreadable` and refuses the binds it governs until that is corrected.

```ldif
dn: cn=staff,cn=password policies,cn=shared
changetype: add
objectClass: freeDSxServerConfig
objectClass: pwdPolicy
cn: staff
pwdAttribute: userPassword
pwdCheckQuality: 1
pwdMinLength: 14

dn: cn=password,cn=shared
changetype: modify
replace: freeDSxPasswordDefaultPolicy
freeDSxPasswordDefaultPolicy: cn=staff,cn=password policies,cn=shared
-
```

## Defining a Policy

### In PHP

A `PasswordPolicy` is composed of four rule groups. Set in the initial settings, it is what the first start stores as the
[default](#the-default-policy). Every field is nullable. A `null` field means "unspecified" and is treated as "no limit".

```php
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordChangeRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordExpirationRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordQualityRules;

$policy = new PasswordPolicy(
    pwdAttribute: 'userPassword',
    quality: new PasswordQualityRules(
        minLength: 8,
        maxLength: 128,
        inHistory: 5,
        checkQuality: 1,
    ),
    change: new PasswordChangeRules(
        minAge: 3600,
        mustChange: true,
        allowUserChange: true,
        safeModify: true,
    ),
    expiration: new PasswordExpirationRules(
        maxAge: 7776000,
        expireWarning: 604800,
        graceAuthnLimit: 3,
    ),
    lockout: new PasswordLockoutRules(
        enabled: true,
        duration: 300,
        maxFailure: 5,
        failureCountInterval: 900,
    ),
);
```

**Note**: All durations are in seconds.

### In the Directory

A policy is an entry carrying the `pwdPolicy` object class. The only required attribute is `pwdAttribute`:

```ldif
dn: cn=contractors,ou=policies,dc=example,dc=com
objectClass: top
objectClass: device
objectClass: pwdPolicy
cn: contractors
pwdAttribute: userPassword
pwdMinLength: 8
pwdInHistory: 5
pwdMaxAge: 7776000
pwdExpireWarning: 604800
pwdGraceAuthNLimit: 3
pwdLockout: TRUE
pwdMaxFailure: 5
pwdLockoutDuration: 300
pwdFailureCountInterval: 900
pwdMustChange: TRUE
pwdSafeModify: TRUE
```

To assign a policy to one user, set `freeDSxPasswordPolicy` on the user entry to the DN of a `pwdPolicy` entry. Deleting
the policy entry removes the assignment too. A user assigned an entry that is not a policy cannot bind until that is
corrected. The manager and registered nodes keep policies of their own.

Under the default rules only the administrator can assign a policy, and an identity granted every attribute still
cannot. To let another identity do it, put an [attribute rule](Access-Control.md#attribute-rules) for it first.

A policy the manager keeps beneath `cn=password policies,cn=shared` is assigned the same way, and the administrator can
do so without being able to read it. It cannot be deleted while a user is assigned it. To move its users to another
policy first, search for them by the assignment:

```php
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;

$assigned = $ldap->paging(
    Operations::search(
        Filters::equal('freeDSxPasswordPolicy', 'cn=staff,cn=password policies,cn=shared'),
        '1.1',
    )->base('dc=example,dc=com'),
);

while ($assigned->hasEntries()) {
    foreach ($assigned->getEntries() as $user) {
        $ldap->sendAndReceive(Operations::modify(
            $user->getDn(),
            Change::replace('freeDSxPasswordPolicy', 'cn=contractors,cn=password policies,cn=shared'),
        ));
    }
}
```

### Subtree-Scoped Policies

A policy can govern a branch of the directory rather than one entry at a time. Add a subentry that carries both
the `subentry` and `pwdPolicy` object classes directly below an administrative point, and its `subtreeSpecification`
decides which entries it applies to:

```ldif
dn: ou=secure,dc=example,dc=com
objectClass: organizationalUnit
ou: secure
administrativeRole: 2.5.23.4

dn: cn=policy,ou=secure,dc=example,dc=com
objectClass: subentry
objectClass: pwdPolicy
cn: policy
subtreeSpecification: { specificExclusions { chopBefore:"ou=contractors" } }
pwdAttribute: userPassword
pwdLockout: TRUE
pwdMaxFailure: 3
```

Every entry under `ou=secure` is then governed by that policy, except the `ou=contractors` branch the specification
chops out. See the subtree specification grammar in RFC 3672 for the full set of components.

Subentries are not returned by ordinary searches. Read one back with a base scope search on its DN, or use the
subentries control.

### Policy Resolution Order

For a given user the governing policy is resolved as:

1. The `pwdPolicy` entry named by the user's `freeDSxPasswordPolicy` (if present).
2. The nearest governing `pwdPolicy` subentry whose `subtreeSpecification` covers the user.
3. The [default policy](#the-default-policy) (if one is named).

If none apply, then no policy is enforced for the user beyond an administrator's disable and the validity window.

To see which policy governs an entry, request `pwdPolicySubentry` by name:

```bash
ldapsearch ... -b "cn=user,dc=example,dc=com" -s base "(objectClass=*)" pwdPolicySubentry
```

It holds the DN of the policy, and is absent when no policy applies. It is not part of `*` or `+`, and cannot be written
or used in a filter. Under the default rules only the administrator can read it.

## Enforced Behaviours

When a check denies an operation, the server returns the appropriate LDAP result code and (when applicable) a
[password policy response control](#client-side) carrying a `PwdPolicyError` code.

### Storage Scheme

`pwdStorageScheme` selects the scheme a password written under the policy is hashed with, overriding the server
default from `PasswordConfig::setStorage()`. The accepted values are `argon2id`, `bcrypt`, `ssha`, `scram-sha-256`,
and `clear`; an unrecognised value fails the write closed. A value that already carries a scheme prefix is stored as
given, and a bulk load uses the server default rather than any governing policy.

`clear` stores the password reversibly, which CRAM-MD5 and every SCRAM variant verify against. `scram-sha-256` lets
SCRAM-SHA-256 authenticate entries governed by that policy without the cleartext.

Work factors stay server-wide: a policy selects only the scheme, applied with the server's factors when it matches the
configured scheme and the scheme's defaults otherwise. Keep `PasswordConfig::setHashLimits()` within reach of any scheme
a policy selects, since a password written above those limits is refused on the next bind (logged as
`ldap.password.hash_over_limits`).

### Quality

`pwdMinLength` and `pwdMaxLength` are enforced by the built-in checker (lengths are measured in characters, not bytes).
`pwdCheckQuality` controls how strictly quality is applied:

- `0`: Quality checking is disabled.
- `1`: Check the password when it is presented in cleartext. Accept it when it cannot be inspected.
- `2`: Check the password; **reject** it when it cannot be inspected (for example, a pre-hashed value).

A too-short password returns `passwordTooShort`. Other quality failure returns `insufficientPasswordQuality`. Both
map to `CONSTRAINT_VIOLATION`. A password Password Modify generates is 16 characters long (64 for a node), or
`pwdMinLength` if that is longer.

### History

With `pwdInHistory` set, the server retains that many superseded values in `pwdHistory` and rejects a new password that
matches any of them, or the current password, with `passwordInHistory` (`CONSTRAINT_VIOLATION`). The value recorded is
the one being replaced, so the window is the current password plus that many previous ones. A Modify that removes the
password without setting another records the removed value too, so it cannot be added back straight after.

History is checked only when users change their own password, as section 3 of the draft lets administrators be exempt.
A reset of another entry's password is not checked, though the value it replaces is still recorded.

`pwdHistory` carries the same protection as `userPassword`, as section 12 of the draft requires. It is confidential in
the schema and readable by no one under the default rules. See
[Confidential Attributes](Access-Control.md#confidential-attributes).

### Minimum Age

`pwdMinAge` rejects a change attempted within that many seconds of the last change (`pwdChangedTime`) with
`passwordTooYoung` (`CONSTRAINT_VIOLATION`). An entry that must change its password is exempt, since the reset
restriction would otherwise leave it no permitted operation.

### Safe Modify

When `pwdSafeModify` is `TRUE`, a change must supply the current password. A missing existing password returns
`mustSupplyOldPassword` (`INSUFFICIENT_ACCESS_RIGHTS`). A supplied-but-incorrect one returns `INVALID_CREDENTIALS`.

### Self-Service Changes

When `pwdAllowUserChange` is `FALSE`, a user changing their own password is denied with `passwordModNotAllowed`
(`INSUFFICIENT_ACCESS_RIGHTS`). Administrative changes to another entry are unaffected.

### Expiration, Warnings, and Grace Logins

With `pwdMaxAge` set, a password expires that many seconds after `pwdChangedTime`. On bind:

- Within `pwdExpireWarning` of expiry, the response control reports `timeBeforeExpiration`.
- Once expired, each bind consumes a grace login capped by `pwdGraceAuthNLimit`, and by `pwdGraceExpiry` seconds
  since expiry if set. The control reports `graceAuthNsRemaining`.
- With no grace left, the bind fails `INVALID_CREDENTIALS` with `passwordExpired`.

> A password with no `pwdChangedTime` is treated as non-expiring. The server stamps `pwdChangedTime` on every
> policy-managed change.

### Account Lockout

When `pwdLockout` is `TRUE`, each failed bind is recorded in `pwdFailureTime`. Reaching `pwdMaxFailure` failures locks
the account by setting `pwdAccountLockedTime`. `pwdFailureCountInterval`, when set, only counts failures within that
recent window.

Only the most recent failures are kept, oldest discarded first, so the attribute cannot grow with every failed bind.
The number kept is the largest of `pwdMaxFailure`, `pwdMaxRecordedFailure`, and the default of 16 otherwise (to properly respect binding delays).

`pwdLockoutDuration` controls how long a lock lasts:

- `0` (or unset): the account stays locked until an administrator unlocks it (see
  [Locking and Unlocking an Account](#locking-and-unlocking-an-account)) or resets its password.
- A positive value: the lock expires after that many seconds. The next bind attempt clears the stale lock. Failures
  then accumulate again and can re-lock the account.

A locked bind returns `INVALID_CREDENTIALS` with the same diagnostic as a wrong password. The response control carries
the `accountLocked` error only with
[PasswordConfig:setReportAccountLock](Configuration.md#passwordconfigsetreportaccountlock).

In a replicated setup, lockout can apply across the whole cluster so failures against a replica count too. See
[Password Policy](Replication.md#password-policy) under Replication.

### Locking and Unlocking an Account

An administrator unlocks an account, keeping its password, by deleting `pwdAccountLockedTime`. The server clears
`pwdFailureTime` with it, and the next failed bind starts a new count.

```php
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Operations;

$ldap->sendAndReceive(Operations::modify(
    'cn=user,dc=example,dc=com',
    Change::reset('pwdAccountLockedTime'),
));
```

Setting `pwdAccountLockedTime` to `000001010000Z` disables the account until an administrator deletes it. A password
change, whether by the user or an administrator, ends a lockout from failed binds but leaves a disabled account
disabled. Any other time is refused with `constraintViolation`, as only failed binds record one.

Under the default rules only the administrator can write `pwdAccountLockedTime`, and a grant of every attribute such
as `RulePresets::fullAccess()` does not include it. `pwdFailureTime` stays managed by the server. An
[idle lockout](#idle-lockout) follows the last successful bind, and an unlock does not lift it.

`RulePresets::accountUnlock()` lets another identity, such as a help desk, lock and unlock the accounts in a target:

```php
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Preset\RulePresets;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;

AclRules::default($administrators)
    ->with(RulePresets::accountUnlock(
        Subject::group('cn=helpdesk,ou=groups,dc=example,dc=com'),
        Target::subtree('ou=people,dc=example,dc=com'),
    ));
```

It also lets that identity read `pwdAccountLockedTime` on any entry, as a grant to read a confidential attribute takes
no target. A delete needs that read: the server refuses a value-level change to an attribute the identity cannot read
(see [Value Modification of an Unreadable Attribute](Conformance.md#value-modification-of-an-unreadable-attribute)).

### Failed Bind Delay

When both `pwdMinDelay` and `pwdMaxDelay` are set to positive values, the server delays the response to a failed
bind to slow brute-force attempts. The delay starts at `pwdMinDelay` seconds on the first consecutive failure and
doubles with each subsequent failure, capped at `pwdMaxDelay`. A bind the policy refuses outright (a locked or idle
account, or one outside its validity window) also waits `pwdMinDelay`, which keeps it from answering faster than a wrong
password.

Note: Either value unset or `0` disables the delay.

### Idle Lockout

When `pwdMaxIdle` is set, an account with no successful bind within that many seconds is locked and answers as a locked
account does. Idleness is measured from `pwdLastSuccess` (stamped by successful binds, to within
[setLastSuccessPrecision](Configuration.md#passwordconfigsetlastsuccessprecision)), falling back to `pwdChangedTime`
when no successful bind has been recorded yet. An account with neither, such as a seeded one that has never bound, is
measured from its `createTimestamp`. Setting `pwdMaxIdle` on an existing directory therefore locks every account that
has never bound and was created longer ago than the limit.

### Change After Reset

When `pwdMustChange` is `TRUE` and an administrator changes another user's password, the server sets `pwdReset`. At the
user's next bind the response control reports `changeAfterReset`, and the session is restricted to bind, unbind,
StartTLS, the RFC 3062 Password Modify, and a modify of the user's own password. Any other operation is rejected
`INSUFFICIENT_ACCESS_RIGHTS` with `changeAfterReset` until the password is changed. A successful self-change clears
`pwdReset` and lifts the restriction without a rebind.

StartTLS is permitted so a client that bound in the clear can protect the connection before changing its password.

Both flags are required, so an entry marked `pwdReset` is only held to a change while `pwdMustChange` is `TRUE`.
Clearing the policy flag releases entries already marked, and leaving it unset turns the feature off entirely: nothing
sets `pwdReset` and nothing enforces it.

### Validity Window

`pwdStartTime` and `pwdEndTime` on a user entry bound the period the password may be used to authenticate. A bind before
`pwdStartTime` or after `pwdEndTime` fails as a locked account does, and reports `accountLocked` where a lock is
reported.

## Custom Quality Checker

To enforce composition or strength rules beyond length, implement `PasswordQualityCheckerInterface` and register it.
The checker receives the cleartext password and the active `PasswordQualityRules`, and returns a `PwdPolicyError` code
to deny, or `null` to accept:

```php
use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Server\Config\PasswordConfig;
use FreeDSx\Ldap\Server\PasswordPolicy\QualityCheck\PasswordQualityCheckerInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordQualityRules;
use FreeDSx\Ldap\ServerOptions;
use SensitiveParameter;

final class ContainsDigitChecker implements PasswordQualityCheckerInterface
{
    public function check(
        #[SensitiveParameter]
        string $plain,
        PasswordQualityRules $rules,
    ): ?int {
        return preg_match('/\d/', $plain) === 1
            ? null
            : PwdPolicyError::INSUFFICIENT_PASSWORD_QUALITY;
    }
}

$passwordConfig = (new PasswordConfig())
    ->setQualityChecker(new ContainsDigitChecker());

$options = new ServerOptions(
    $databaseConfig,
    passwordConfig: $passwordConfig,
);
```

The default checker (`DefaultPasswordQualityChecker`) enforces `pwdMinLength` / `pwdMaxLength` and honours
`pwdCheckQuality`.

## Client Side

A client requests policy feedback by attaching the password policy request control to a bind, modify, or password
modify request:

```php
use FreeDSx\Ldap\Controls;

$response = $ldap->bind('cn=user,dc=example,dc=com', 'secret', Controls::pwdPolicy());
```

Read the response control to surface warnings and errors:

```php
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\PwdPolicyResponseControl;

$control = $response->controls()->get(Control::OID_PWD_POLICY);

if ($control instanceof PwdPolicyResponseControl) {
    $secondsLeft = $control->getTimeBeforeExpiration();
    $graceLeft = $control->getGraceAttemptsRemaining();
    $error = $control->getError();
}
```

`getError()` returns one of the `PwdPolicyError` constants: `PASSWORD_EXPIRED`, `ACCOUNT_LOCKED`, `CHANGE_AFTER_RESET`,
`PASSWORD_MOD_NOT_ALLOWED`, `MUST_SUPPLY_OLD_PASSWORD`, `INSUFFICIENT_PASSWORD_QUALITY`, `PASSWORD_TOO_SHORT`,
`PASSWORD_TOO_YOUNG`, or `PASSWORD_IN_HISTORY`.

## Operational Attributes

The server manages these attributes on user entries; they are written with system privileges and should not be set by
clients:

| Attribute              | Purpose                                                          |
|------------------------|------------------------------------------------------------------|
| `pwdChangedTime`       | Time of the last password change; drives age and expiration.     |
| `pwdFailureTime`       | Timestamps of recent failed binds.                               |
| `pwdAccountLockedTime` | Time failed binds locked the account, or `000001010000Z` when an administrator disabled it. |
| `pwdAccountUnlockedTime` | Time the account was last unlocked; failures at or before it no longer count. |
| `pwdHistory`           | Previous passwords kept for `pwdInHistory`; confidential.        |
| `pwdGraceUseTime`      | Timestamps of grace logins used after expiration.                |
| `pwdLastSuccess`       | Time of the last successful bind.                                |
| `pwdReset`             | Set when an administrative reset requires a change at next bind. |

`freeDSxPasswordPolicy`, `pwdStartTime`, and `pwdEndTime` are read from the user entry but managed by the operator.

All of these are confidential in the schema, as section 12 of the draft recommends. Under the default rules only the
administrator can read or filter on them, except `pwdHistory`, which no one can read. A client that requests the
password policy response control on bind still learns whether it must change its password, how many grace logins
remain, and, within `pwdExpireWarning`, when the password expires. It learns that the account is locked only with
[PasswordConfig:setReportAccountLock](Configuration.md#passwordconfigsetreportaccountlock). See
[Confidential Attributes](Access-Control.md#confidential-attributes).

## Not Yet Enforced / Limitations

- Policy is assumed to apply to `userPassword`. Custom password attributes are not supported.
- A pre-encoded `userPassword` value supplied directly cannot be checked against policy; only administrators may
  supply one, unless pre-encoded values are explicitly allowed.
