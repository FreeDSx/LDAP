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

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\BuiltInRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ExtendedOperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\ReplicaNodeSubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\AccessControl\Target\AnyTargetMatcher;
use FreeDSx\Ldap\Server\AccessControl\Target\TargetMatcherInterface;

/**
 * Grants replicas, by default every registered read-only node, the search, the content-sync control and the
 * password-policy forward, the target bounding both what is synced and which entries policy state is forwarded for.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ReplicaGrants implements AclPresetInterface
{
    public function __construct(
        private SubjectMatcherInterface $replica = new ReplicaNodeSubjectMatcher(),
        private TargetMatcherInterface $target = new AnyTargetMatcher(),
    ) {}

    public function applyTo(AclRules $rules): AclRules
    {
        return $rules
            ->append(...BuiltInRule::Replicas->naming(
                // A rule for users reaches no node, which would leave a replica nothing to copy.
                OperationRule::allow(
                    $this->replica,
                    $this->target,
                    OperationType::Search,
                ),
                ControlRule::allow(
                    $this->replica,
                    $this->target,
                    Control::OID_SYNC_REQUEST,
                ),
                ExtendedOperationRule::allow(
                    $this->replica,
                    ExtendedRequest::OID_PPOLICY_STATE_FORWARD,
                ),
            ))
            // Bounds the entries the targetless forward may reach, ahead of the credential protection's deny on the lock.
            ->prepend(...BuiltInRule::Replicas->naming(AttributeRule::allow(
                $this->replica,
                $this->target,
                PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                PasswordPolicyOid::NAME_PWD_LAST_SUCCESS,
                PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
            )->forWrite()));
    }
}
