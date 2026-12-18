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
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeModifyRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ConfidentialAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\AccessControl\Target\AnyTargetMatcher;
use FreeDSx\Ldap\Server\AccessControl\Target\TargetMatcherInterface;

/**
 * Lets a subject lock and unlock the accounts in the target by a Modify of the lock alone, and read the lock anywhere.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class AccountUnlock implements AclPresetInterface
{
    public function __construct(
        private SubjectMatcherInterface $subject,
        private TargetMatcherInterface $target = new AnyTargetMatcher(),
    ) {}

    public function applyTo(AclRules $rules): AclRules
    {
        return $rules
            ->append(
                AttributeModifyRule::allow(
                    $this->subject,
                    $this->target,
                    PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                ),
                ConfidentialAccessRule::allow(
                    $this->subject,
                    PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                ),
            )
            // Ahead of the credential protection's deny on the lock.
            ->prepend(AttributeRule::allow(
                $this->subject,
                $this->target,
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            )->forWrite());
    }
}
