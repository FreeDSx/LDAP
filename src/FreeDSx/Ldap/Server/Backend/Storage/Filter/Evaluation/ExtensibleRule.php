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

namespace FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation;

use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedAssertionInterface;

/**
 * The comparator an extensible match item applies, and whether its rule orders values rather than equating them.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ExtensibleRule
{
    /**
     * The same rule marked as tested against one value and shared by every item applying it, or null on that twin.
     */
    public ?ExtensibleRule $tested;

    public function __construct(
        public MatchingRuleComparatorInterface $comparator,
        public bool $isOrdering,
        bool $isTested = false,
    ) {
        $this->tested = $isTested
            ? null
            : new self(
                $comparator,
                $isOrdering,
                isTested: true,
            );
    }

    /**
     * RFC 4517: an ordering rule is TRUE when the attribute value is less than the assertion value.
     */
    public function matches(
        string $value,
        string $assertion,
    ): bool {
        return $this->isOrdering
            ? $this->comparator->compare(
                $value,
                $assertion,
            ) < 0
            : $this->comparator->equals(
                $value,
                $assertion,
            );
    }

    /**
     * The assertion prepared once, answering every value it meets as testing that value directly would.
     */
    public function prepare(string $assertion): PreparedAssertionInterface
    {
        $prepared = $this->comparator->prepare($assertion);

        return $this->isOrdering
            ? new LessThanAssertion($prepared)
            : $prepared;
    }
}
