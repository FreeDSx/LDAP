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

namespace FreeDSx\Ldap\Server\AccessControl\Policy;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Rule\AclRuleInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeModifyRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\BuiltInRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ConfidentialAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ExtendedOperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\FilterAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRuleInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\EveryIdentitySubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Subject\NonAdministratorSubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\AccessControl\Target\AdministratorTargetMatcher;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;
use FreeDSx\Ldap\Server\GeneratedEntry;

/**
 * The access rules every directory applies around the stored ones, in the order they are checked.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class BuiltInRules
{
    private function __construct() {}

    /**
     * The rule checked ahead of the stored ones to keep anyone they delegate to from becoming an administrator.
     *
     * @param list<SubjectMatcherInterface> $administrators
     */
    public static function administratorEntries(array $administrators): OperationRule
    {
        return OperationRule::deny(
            new NonAdministratorSubjectMatcher($administrators),
            new AdministratorTargetMatcher($administrators),
            OperationType::Add,
            OperationType::Modify,
            OperationType::ModifyDn,
            OperationType::Delete,
        )->named(BuiltInRule::AdministratorEntries->value);
    }

    /**
     * The rules checked after the stored ones.
     */
    public static function all(Schema $schema): AclRules
    {
        return AclRules::fromEmpty(
            operations: self::operations(),
            attributes: self::attributes(),
            controls: self::controls(),
            extendedOps: self::extendedOperations(),
            confidential: self::confidentialReads(),
            relocations: self::relocations(),
        )->prepend(...self::secretProtection($schema->secretAttributeNames()));
    }

    /**
     * @return list<OperationRuleInterface>
     */
    private static function operations(): array
    {
        $monitor = Target::dn(GeneratedEntry::Monitor->dn()->toString());

        return [
            OperationRule::allow(
                Subject::administrators(),
                $monitor,
                OperationType::Search,
            )->named(BuiltInRule::MonitorAccess->value),
            OperationRule::deny(
                new EveryIdentitySubjectMatcher(),
                $monitor,
                OperationType::Search,
            )->named(BuiltInRule::MonitorAccess->value),
            OperationRule::allow(
                Subject::authenticated(),
                Target::any(),
                OperationType::Search,
                OperationType::Compare,
            )->named(BuiltInRule::AuthenticatedReads->value),
            OperationRule::allow(Subject::administrators())->named(BuiltInRule::Administrators->value),
            AttributeModifyRule::allow(
                Subject::self(),
                Target::any(),
                AttributeTypeOid::NAME_USER_PASSWORD,
            )->named(BuiltInRule::SelfPassword->value),
            // The rules for users never match a node.
            OperationRule::allow(
                Subject::replicaNodes(),
                Target::any(),
                OperationType::Search,
            )->named(BuiltInRule::Replicas->value),
        ];
    }

    /**
     * @return list<AttributeRule>
     */
    private static function attributes(): array
    {
        return [
            // A replica forwards the account lock denied below.
            AttributeRule::allow(
                Subject::replicaNodes(),
                Target::any(),
                PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                PasswordPolicyOid::NAME_PWD_LAST_SUCCESS,
                PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
            )
                ->forWrite()
                ->named(BuiltInRule::Replicas->value),
            AttributeRule::allow(
                Subject::self(),
                Target::any(),
                AttributeTypeOid::NAME_USER_PASSWORD,
            )
                ->forWrite()
                ->named(BuiltInRule::SelfPassword->value),
            AttributeRule::allow(Subject::administrators())
                ->forWrite()
                ->named(BuiltInRule::Administrators->value),
            AttributeRule::deny(
                new EveryIdentitySubjectMatcher(),
                Target::any(),
                AttributeTypeOid::NAME_USER_PASSWORD,
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY,
                AttributeTypeOid::NAME_FREEDSX_CERTIFICATE_FINGERPRINT,
            )
                ->forWrite()
                ->named(BuiltInRule::CredentialProtection->value),
        ];
    }

    /**
     * @param list<string> $secrets
     *
     * @return list<AclRuleInterface>
     */
    private static function secretProtection(array $secrets): array
    {
        // A rule that names no attribute covers every one.
        if ($secrets === []) {
            return [];
        }
        $everyone = new EveryIdentitySubjectMatcher();

        return [
            AttributeRule::deny(
                $everyone,
                Target::any(),
                ...$secrets,
            )
                ->forRead()
                ->named(BuiltInRule::CredentialProtection->value),
            // A filter would confirm a guess at a value the identity may not read.
            FilterAccessRule::deny(
                $everyone,
                ...$secrets,
            )->named(BuiltInRule::CredentialProtection->value),
        ];
    }

    /**
     * @return list<ControlRule>
     */
    private static function controls(): array
    {
        return [
            ControlRule::allow(Subject::administrators())->named(BuiltInRule::Administrators->value),
            ControlRule::allow(
                Subject::replicaNodes(),
                Target::any(),
                Control::OID_SYNC_REQUEST,
            )->named(BuiltInRule::Replicas->value),
        ];
    }

    /**
     * @return list<ExtendedOperationRule>
     */
    private static function extendedOperations(): array
    {
        return [
            ExtendedOperationRule::allow(Subject::administrators())->named(BuiltInRule::Administrators->value),
            ExtendedOperationRule::allow(
                Subject::replicaNodes(),
                ExtendedRequest::OID_PPOLICY_STATE_FORWARD,
            )->named(BuiltInRule::Replicas->value),
        ];
    }

    /**
     * @return list<ConfidentialAccessRule>
     */
    private static function confidentialReads(): array
    {
        return [
            ConfidentialAccessRule::allow(
                Subject::administrators(),
                ...PasswordPolicyOid::STATE_ATTRIBUTES,
            )->named(BuiltInRule::Administrators->value),
        ];
    }

    /**
     * @return list<RelocationRule>
     */
    private static function relocations(): array
    {
        return [
            RelocationRule::allow(Subject::administrators())->named(BuiltInRule::Administrators->value),
        ];
    }
}
