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
use FreeDSx\Ldap\Schema\Matching\PreparedSubstringInterface;
use FreeDSx\Ldap\Schema\Matching\SubstringAssertion;

/**
 * A substring assertion its rule matches as given, for a rule with nothing worth preparing once.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class UnpreparedSubstring implements PreparedSubstringInterface
{
    public function __construct(
        private MatchingRuleComparatorInterface $rule,
        private SubstringAssertion $assertion,
    ) {}

    public function matches(string $value): bool
    {
        return $this->rule->substringMatches(
            $value,
            $this->assertion,
        );
    }
}
