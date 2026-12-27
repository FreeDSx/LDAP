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

use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;

/**
 * An ordered access control rule gating whether an attribute may be named in a search filter.
 *
 * Separate from a read deny, which strips the value but leaves the attribute usable in a filter.
 *
 * Carries no target since a filter is answered before a search runs.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class FilterAccessRule implements AclRuleInterface
{
    use RuleEffectAndSubjectTrait;
    use TargetlessSubjectTrait;

    /**
     * @param string[] $attributes Attribute names. Empty matches every attribute.
     * @param list<string> $exceptAttributes Names a rule for every attribute leaves to a later one.
     */
    private function __construct(
        private Effect $effect,
        private SubjectMatcherInterface $subject,
        private array $attributes,
        private ?string $name = null,
        private array $exceptAttributes = [],
    ) {
        self::assertSubjectNeedsNoTarget($subject);
    }

    public function named(?string $name): static
    {
        return new self(
            $this->effect,
            $this->subject,
            $this->attributes,
            $name,
            $this->exceptAttributes,
        );
    }

    /**
     * The same rule leaving these attributes to a later one.
     *
     * @internal
     *
     * @param list<string> $attributes
     */
    public function except(array $attributes): self
    {
        return new self(
            $this->effect,
            $this->subject,
            $this->attributes,
            $this->name,
            $attributes,
        );
    }

    /**
     * @internal
     *
     * @return list<string>
     */
    public function getExceptAttributes(): array
    {
        return $this->exceptAttributes;
    }

    /**
     * @return string[]
     */
    public function getAttributes(): array
    {
        return $this->attributes;
    }

    public static function allow(
        SubjectMatcherInterface $subject,
        string ...$attributes,
    ): self {
        return new self(
            Effect::Allow,
            $subject,
            $attributes,
        );
    }

    public static function deny(
        SubjectMatcherInterface $subject,
        string ...$attributes,
    ): self {
        return new self(
            Effect::Deny,
            $subject,
            $attributes,
        );
    }
}
