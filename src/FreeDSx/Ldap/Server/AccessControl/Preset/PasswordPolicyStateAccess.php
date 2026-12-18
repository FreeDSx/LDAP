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

use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Rule\ConfidentialAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;

/**
 * Appends a grant letting a subject read the password policy state attributes, alongside any grant already made.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class PasswordPolicyStateAccess implements AclPresetInterface
{
    public function __construct(private SubjectMatcherInterface $subject) {}

    public function applyTo(AclRules $rules): AclRules
    {
        return $rules->append(ConfidentialAccessRule::allow(
            $this->subject,
            ...RulePresets::PASSWORD_POLICY_STATE_ATTRIBUTES,
        ));
    }
}
