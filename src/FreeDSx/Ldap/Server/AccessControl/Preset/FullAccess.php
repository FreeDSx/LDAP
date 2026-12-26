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
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\AccessControl\Target\AnyTargetMatcher;
use FreeDSx\Ldap\Server\AccessControl\Target\TargetMatcherInterface;

/**
 * Every operation, every attribute write and relocation over the target, but no control, extended operation or
 * confidential attribute, which are gated separately.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class FullAccess implements AclPresetInterface
{
    /**
     * @param ?string $name The name a denial reports the rules by, or null for none.
     */
    public function __construct(
        private SubjectMatcherInterface $subject,
        private TargetMatcherInterface $target = new AnyTargetMatcher(),
        private ?string $name = null,
    ) {}

    public function applyTo(AclRules $rules): AclRules
    {
        return $rules->append(
            OperationRule::allow(
                $this->subject,
                $this->target,
            )->named($this->name),
            AttributeRule::allow(
                $this->subject,
                $this->target,
            )->forWrite()->named($this->name),
            RelocationRule::allow(
                $this->subject,
                $this->target,
            )->named($this->name),
        );
    }
}
