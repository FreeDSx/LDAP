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

use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;

/**
 * An ordered access control rule gating use of a privileged extended operation by OID.
 *
 * Extended operations name no entry, so this rule carries no target and can only depend on the subject.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ExtendedOperationRule implements AclRuleInterface
{
    use RuleEffectAndSubjectTrait;
    use TargetlessSubjectTrait;

    /**
     * The extended operations refused unless a rule allows them.
     *
     * @internal
     */
    public const PRIVILEGED = [
        ExtendedRequest::OID_PPOLICY_STATE_FORWARD,
    ];

    /**
     * @param string[] $extendedOpOids Extended operation request OIDs; empty matches all extended operations.
     */
    public function __construct(
        private Effect $effect,
        private SubjectMatcherInterface $subject,
        private array $extendedOpOids,
        private ?string $name = null,
    ) {
        self::assertSubjectNeedsNoTarget($subject);
    }

    public function named(?string $name): static
    {
        return new self(
            $this->effect,
            $this->subject,
            $this->extendedOpOids,
            $name,
        );
    }

    /**
     * @return string[]
     */
    public function getExtendedOperationOids(): array
    {
        return $this->extendedOpOids;
    }

    public static function allow(
        SubjectMatcherInterface $subject,
        string ...$extendedOpOids,
    ): self {
        return new self(
            Effect::Allow,
            $subject,
            $extendedOpOids,
        );
    }

    public static function deny(
        SubjectMatcherInterface $subject,
        string ...$extendedOpOids,
    ): self {
        return new self(
            Effect::Deny,
            $subject,
            $extendedOpOids,
        );
    }
}
