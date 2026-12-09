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

namespace FreeDSx\Ldap\Schema\Matching\Assertion;

use FreeDSx\Ldap\Schema\Matching\BitMaskTrait;
use FreeDSx\Ldap\Schema\Matching\PreparedAssertionInterface;
use FreeDSx\Ldap\Schema\Validation\Syntax\IntegerSyntaxValidator;

/**
 * A bit mask read once: a value matches with every bit set (bitAnd), or with any bit set (bitOr).
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class BitMaskAssertion implements PreparedAssertionInterface
{
    use BitMaskTrait;

    /**
     * @param ?int $mask The mask, or null when the assertion is not one the rule can apply.
     */
    public function __construct(
        private IntegerSyntaxValidator $integers,
        private bool $requireAllBits,
        private ?int $mask,
        private int $number,
    ) {}

    public function compare(string $value): int
    {
        return (int) $value <=> $this->number;
    }

    /**
     * A value outside the integers the rule applies to has no bits to test and matches nothing.
     */
    public function matches(string $value): bool
    {
        $integer = $this->integerOf(
            $this->integers,
            $value,
        );

        if ($this->mask === null || $integer === null) {
            return false;
        }

        return $this->requireAllBits
            ? ($integer & $this->mask) === $this->mask
            : ($integer & $this->mask) !== 0;
    }
}
