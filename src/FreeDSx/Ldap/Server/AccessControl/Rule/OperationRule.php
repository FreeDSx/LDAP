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

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\AccessControl\Target\AnyTargetMatcher;
use FreeDSx\Ldap\Server\AccessControl\Target\TargetMatcherInterface;

use function array_diff;
use function array_values;
use function in_array;

/**
 * An ordered access control rule evaluated by authorize().
 *
 * An empty $operations list matches all operation types.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class OperationRule implements OperationRuleInterface
{
    use RuleEffectAndSubjectTrait;

    /**
     * @param OperationType[] $operations Empty matches all operation types.
     * @param list<string> $exceptAttributes Lowercase names of attributes whose changes it leaves to a later rule.
     *
     * @throws InvalidArgumentException when Password Modify is named
     */
    public function __construct(
        private Effect $effect,
        private SubjectMatcherInterface $subject,
        private TargetMatcherInterface $target,
        private array $operations,
        private ?string $name = null,
        private array $exceptAttributes = [],
    ) {
        // A deny of Password Modify would never be checked.
        if (in_array(OperationType::PasswordModify, $operations, true)) {
            throw new InvalidArgumentException(
                'An operation rule cannot name Password Modify, which is decided as a Modify of userPassword.',
            );
        }
    }

    public function named(?string $name): static
    {
        return new self(
            $this->effect,
            $this->subject,
            $this->target,
            $this->operations,
            $name,
            $this->exceptAttributes,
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

    public function getTarget(): TargetMatcherInterface
    {
        return $this->target;
    }

    /**
     * @return OperationType[]
     */
    public function getOperations(): array
    {
        return $this->operations;
    }

    public function decides(OperationType $operation): bool
    {
        return $this->operations === []
            || in_array(
                $operation,
                $this->operations,
                true,
            );
    }

    /**
     * Every attribute without an exception when this decides a Modify.
     */
    public function covering(array $attributes): array
    {
        if (!$this->decides(OperationType::Modify)) {
            return [];
        }

        return $this->exceptAttributes === []
            ? $attributes
            : array_values(array_diff(
                $attributes,
                $this->exceptAttributes,
            ));
    }

    /**
     * @throws InvalidArgumentException when Password Modify is named
     */
    public static function allow(
        SubjectMatcherInterface $subject,
        TargetMatcherInterface $target = new AnyTargetMatcher(),
        OperationType ...$operations,
    ): self {
        return new self(
            Effect::Allow,
            $subject,
            $target,
            $operations,
        );
    }

    /**
     * @throws InvalidArgumentException when Password Modify is named
     */
    public static function deny(
        SubjectMatcherInterface $subject,
        TargetMatcherInterface $target = new AnyTargetMatcher(),
        OperationType ...$operations,
    ): self {
        return new self(
            Effect::Deny,
            $subject,
            $target,
            $operations,
        );
    }
}
