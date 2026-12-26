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

use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Rule\AclRuleInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeModifyRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\BuiltInRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ConfidentialAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ExtendedOperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\EveryIdentitySubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\AnyTargetMatcher;

/**
 * Puts the credential rules first: userPassword and Password Modify for self and the administrator, userPassword and
 * pwdHistory readable by no one, and the lock, assigned policy, policy state, privileged controls and extended
 * operations for the administrator only.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class CredentialProtection implements AclPresetInterface
{
    public function applyTo(AclRules $rules): AclRules
    {
        return $rules
            ->prepend(
                ...BuiltInRule::SelfPassword->naming(...self::selfRules()),
                ...BuiltInRule::Administrators->naming(...self::administratorRules()),
                ...BuiltInRule::CredentialProtection->naming(...self::denials()),
            )
            // Appended rather than prepended, letting an earlier Modify deny still hold.
            ->append(...BuiltInRule::SelfPassword->naming(AttributeModifyRule::allow(
                Subject::self(),
                new AnyTargetMatcher(),
                'userPassword',
            )));
    }

    /**
     * @return list<AclRuleInterface>
     */
    private static function selfRules(): array
    {
        return [
            OperationRule::allow(
                Subject::self(),
                new AnyTargetMatcher(),
                OperationType::PasswordModify,
            ),
            AttributeRule::allow(
                Subject::self(),
                new AnyTargetMatcher(),
                'userPassword',
            )->forWrite(),
        ];
    }

    /**
     * @return list<AclRuleInterface>
     */
    private static function administratorRules(): array
    {
        $administrators = Subject::administrators();

        return [
            OperationRule::allow(
                $administrators,
                new AnyTargetMatcher(),
                OperationType::PasswordModify,
            ),
            AttributeRule::allow(
                $administrators,
                new AnyTargetMatcher(),
                'userPassword',
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY,
            )->forWrite(),
            ControlRule::allow($administrators),
            ExtendedOperationRule::allow($administrators),
            ConfidentialAccessRule::allow(
                $administrators,
                ...RulePresets::PASSWORD_POLICY_STATE_ATTRIBUTES,
            ),
        ];
    }

    /**
     * @return list<AclRuleInterface>
     */
    private static function denials(): array
    {
        $everyone = new EveryIdentitySubjectMatcher();

        return [
            OperationRule::deny(
                $everyone,
                new AnyTargetMatcher(),
                OperationType::PasswordModify,
            ),
            AttributeRule::deny(
                $everyone,
                new AnyTargetMatcher(),
                'userPassword',
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY,
            )->forWrite(),
            AttributeRule::deny(
                $everyone,
                new AnyTargetMatcher(),
                'userPassword',
                PasswordPolicyOid::NAME_PWD_HISTORY,
            )->forRead(),
        ];
    }
}
