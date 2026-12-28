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

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\AccessControl\Target\AnyTargetMatcher;
use FreeDSx\Ldap\Server\AccessControl\Target\TargetMatcherInterface;

use function array_intersect;
use function array_map;
use function array_values;
use function explode;

/**
 * An ordered operation rule that decides a Modify only for the changes to the named attributes.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class AttributeModifyRule implements OperationRuleInterface
{
    use RuleEffectAndSubjectTrait;

    /**
     * @var non-empty-list<string>
     */
    private array $attributes;

    /**
     * @param string[] $attributes Attribute names, normalized here so a rule matches however it was spelled.
     *
     * @throws InvalidArgumentException when no attribute is named
     */
    public function __construct(
        private Effect $effect,
        private SubjectMatcherInterface $subject,
        private TargetMatcherInterface $target,
        array $attributes,
        private ?string $name = null,
    ) {
        // A rule covering every attribute is an OperationRule, and reading an empty list that way would widen the grant.
        if ($attributes === []) {
            throw new InvalidArgumentException('An attribute modify rule must name at least one attribute.');
        }

        foreach ($attributes as $attribute) {
            self::assertNamesAType($attribute);
        }

        $this->attributes = array_values(array_map(
            Attribute::normalizeName(...),
            $attributes,
        ));
    }

    public function named(?string $name): static
    {
        return new self(
            $this->effect,
            $this->subject,
            $this->target,
            $this->attributes,
            $name,
        );
    }

    public function getTarget(): TargetMatcherInterface
    {
        return $this->target;
    }

    /**
     * @return non-empty-list<string>
     */
    public function getAttributes(): array
    {
        return $this->attributes;
    }

    /**
     * Never, as this decides a Modify only for the attributes it names.
     */
    public function decides(OperationType $operation): bool
    {
        return false;
    }

    public function covering(array $attributes): array
    {
        return array_values(array_intersect(
            $attributes,
            $this->attributes,
        ));
    }

    /**
     * @throws InvalidArgumentException when no attribute is named
     */
    public static function allow(
        SubjectMatcherInterface $subject,
        TargetMatcherInterface $target = new AnyTargetMatcher(),
        string ...$attributes,
    ): self {
        return new self(
            Effect::Allow,
            $subject,
            $target,
            $attributes,
        );
    }

    /**
     * @throws InvalidArgumentException when no attribute is named
     */
    public static function deny(
        SubjectMatcherInterface $subject,
        TargetMatcherInterface $target = new AnyTargetMatcher(),
        string ...$attributes,
    ): self {
        return new self(
            Effect::Deny,
            $subject,
            $target,
            $attributes,
        );
    }

    /**
     * @throws InvalidArgumentException when the name has no attribute type before its options
     */
    private static function assertNamesAType(string $attribute): void
    {
        if (explode(';', $attribute, 2)[0] !== '') {
            return;
        }

        throw new InvalidArgumentException('An attribute modify rule must name each attribute by its type.');
    }
}
