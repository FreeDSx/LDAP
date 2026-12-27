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

namespace FreeDSx\Ldap\Server\AccessControl\Rule;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\AccessControl\Target\AnyTargetMatcher;
use FreeDSx\Ldap\Server\AccessControl\Target\TargetMatcherInterface;

/**
 * An ordered access control rule gating use of a request control by OID.
 *
 * An empty $controlOids list matches all controls.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ControlRule implements AclRuleInterface
{
    use RuleEffectAndSubjectTrait;

    /**
     * The controls refused unless a rule allows them, fixed because each conveys authority no other check covers.
     *
     * @internal
     */
    public const PRIVILEGED = [
        Control::OID_RELAX_RULES,
        Control::OID_SYNC_REQUEST,
        Control::OID_SUBTREE_DELETE,
    ];

    /**
     * @param string[] $controlOids Control type OIDs. Empty matches all controls.
     */
    public function __construct(
        private Effect $effect,
        private SubjectMatcherInterface $subject,
        private TargetMatcherInterface $target,
        private array $controlOids,
        private ?string $name = null,
    ) {}

    public function named(?string $name): static
    {
        return new self(
            $this->effect,
            $this->subject,
            $this->target,
            $this->controlOids,
            $name,
        );
    }

    public function getTarget(): TargetMatcherInterface
    {
        return $this->target;
    }

    /**
     * @return string[]
     */
    public function getControlOids(): array
    {
        return $this->controlOids;
    }

    public static function allow(
        SubjectMatcherInterface $subject,
        TargetMatcherInterface $target = new AnyTargetMatcher(),
        string ...$controlOids,
    ): self {
        return new self(
            Effect::Allow,
            $subject,
            $target,
            $controlOids,
        );
    }

    public static function deny(
        SubjectMatcherInterface $subject,
        TargetMatcherInterface $target = new AnyTargetMatcher(),
        string ...$controlOids,
    ): self {
        return new self(
            Effect::Deny,
            $subject,
            $target,
            $controlOids,
        );
    }
}
