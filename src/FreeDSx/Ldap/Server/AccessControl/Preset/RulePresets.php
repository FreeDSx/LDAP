<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace FreeDSx\Ldap\Server\AccessControl\Preset;

use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\AccessControl\Subject\ReplicaNodeSubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\AccessControl\Target\AnyTargetMatcher;
use FreeDSx\Ldap\Server\AccessControl\Target\TargetMatcherInterface;

/**
 * Builds the presets AclRules::with() applies, so a policy needs this one import for all of them.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class RulePresets
{
    /**
     * Personal attributes an identity may change on its own entry, so callers can extend rather than retype them.
     *
     * @var list<string>
     */
    public const SELF_WRITABLE_ATTRIBUTES = [
        'description',
        'displayName',
        'givenName',
        'initials',
        'jpegPhoto',
        'labeledURI',
    ];

    /**
     * The confidential password policy state attributes the credential protection grants to the administrator.
     *
     * @var list<string>
     */
    public const PASSWORD_POLICY_STATE_ATTRIBUTES = [
        PasswordPolicyOid::NAME_PWD_CHANGED_TIME,
        PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        PasswordPolicyOid::NAME_PWD_ACCOUNT_UNLOCKED_TIME,
        PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
        PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
        PasswordPolicyOid::NAME_PWD_START_TIME,
        PasswordPolicyOid::NAME_PWD_END_TIME,
        PasswordPolicyOid::NAME_PWD_LAST_SUCCESS,
        PasswordPolicyOid::NAME_PWD_RESET,
        PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY,
        PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY,
    ];

    private function __construct() {}

    public static function fullAccess(
        SubjectMatcherInterface $subject,
        TargetMatcherInterface $target = new AnyTargetMatcher(),
    ): FullAccess {
        return new FullAccess(
            $subject,
            $target,
        );
    }

    public static function credentialProtection(?SubjectMatcherInterface $administrators = null): CredentialProtection
    {
        return new CredentialProtection($administrators);
    }

    /**
     * @param list<string> $attributes Attributes writable on one's own entry; an empty list grants nothing.
     */
    public static function selfServiceWrites(array $attributes = self::SELF_WRITABLE_ATTRIBUTES): SelfServiceWrites
    {
        return new SelfServiceWrites($attributes);
    }

    public static function accountUnlock(
        SubjectMatcherInterface $subject,
        TargetMatcherInterface $target = new AnyTargetMatcher(),
    ): AccountUnlock {
        return new AccountUnlock(
            $subject,
            $target,
        );
    }

    public static function replicaGrants(
        SubjectMatcherInterface $replica = new ReplicaNodeSubjectMatcher(),
        TargetMatcherInterface $target = new AnyTargetMatcher(),
    ): ReplicaGrants {
        return new ReplicaGrants(
            $replica,
            $target,
        );
    }

    public static function passwordPolicyStateAccess(SubjectMatcherInterface $subject): PasswordPolicyStateAccess
    {
        return new PasswordPolicyStateAccess($subject);
    }

    public static function withheldAttributes(
        SubjectMatcherInterface $subject,
        string $attribute,
        string ...$attributes,
    ): WithheldAttributes {
        return new WithheldAttributes(
            $subject,
            $attribute,
            ...$attributes,
        );
    }

    /**
     * Searches of cn=monitor for the subject only, or for nobody when it is null.
     */
    public static function monitorAccess(?SubjectMatcherInterface $subject): GeneratedEntryAccess
    {
        return GeneratedEntryAccess::monitor($subject);
    }

    /**
     * Searches of the subschema subentry for the subject only, or for nobody when it is null.
     */
    public static function subschemaAccess(?SubjectMatcherInterface $subject): GeneratedEntryAccess
    {
        return GeneratedEntryAccess::subschema($subject);
    }
}
