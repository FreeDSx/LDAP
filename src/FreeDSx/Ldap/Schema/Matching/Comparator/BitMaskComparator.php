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

namespace FreeDSx\Ldap\Schema\Matching\Comparator;

use FreeDSx\Ldap\Schema\Matching\Assertion\BitMaskAssertion;
use FreeDSx\Ldap\Schema\Matching\Assertion\UnpreparedSubstring;
use FreeDSx\Ldap\Schema\Matching\AssertionDomainInterface;
use FreeDSx\Ldap\Schema\Matching\BitMaskTrait;
use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedAssertionInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedSubstringInterface;
use FreeDSx\Ldap\Schema\Matching\SubstringAssertion;
use FreeDSx\Ldap\Schema\Validation\Syntax\IntegerSyntaxValidator;

/**
 * Bit-mask comparator for bitwise AND (bitAndMatch) and OR (bitOrMatch) matching rules.
 */
final readonly class BitMaskComparator implements MatchingRuleComparatorInterface, AssertionDomainInterface
{
    use BitMaskTrait;

    public function __construct(
        private bool $requireAllBits,
        private IntegerSyntaxValidator $integers = new IntegerSyntaxValidator(),
    ) {}

    public function equals(
        string $a,
        string $b,
    ): bool {
        return $this->prepare($b)->matches($a);
    }

    public function compare(
        string $a,
        string $b,
    ): int {
        return $this->prepare($b)->compare($a);
    }

    public function substringMatches(
        string $value,
        SubstringAssertion $assertion,
    ): bool {
        return false;
    }

    public function prepare(string $assertion): PreparedAssertionInterface
    {
        return new BitMaskAssertion(
            $this->integers,
            $this->requireAllBits,
            $this->integerOf(
                $this->integers,
                $assertion,
            ),
            (int) $assertion,
        );
    }

    public function prepareSubstring(SubstringAssertion $assertion): PreparedSubstringInterface
    {
        return new UnpreparedSubstring(
            $this,
            $assertion,
        );
    }

    /**
     * OpenLDAP and 389DS both answer a mask past the 64-bit range as Undefined: it has no bits to test.
     */
    public function accepts(string $assertion): bool
    {
        return $this->integerOf(
            $this->integers,
            $assertion,
        ) !== null;
    }
}
