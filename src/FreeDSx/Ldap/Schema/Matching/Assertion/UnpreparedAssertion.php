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

use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedAssertionInterface;

/**
 * An assertion its rule compares as given, for a rule with nothing worth preparing once.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class UnpreparedAssertion implements PreparedAssertionInterface
{
    public function __construct(
        private MatchingRuleComparatorInterface $rule,
        private string $assertion,
    ) {}

    public function compare(string $value): int
    {
        return $this->rule->compare(
            $value,
            $this->assertion,
        );
    }

    public function matches(string $value): bool
    {
        return $this->rule->equals(
            $value,
            $this->assertion,
        );
    }
}
