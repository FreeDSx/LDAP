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

use FreeDSx\Ldap\Schema\Matching\IndexableComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedAssertionInterface;

use function strcmp;

/**
 * An assertion held as its rule's key, for a rule that equates values by their keys and orders by the keys' bytes.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class KeyedAssertion implements PreparedAssertionInterface
{
    public function __construct(
        private MatchingRuleComparatorInterface&IndexableComparatorInterface $rule,
        private string $assertion,
        private string $key,
    ) {}

    public function compare(string $value): int
    {
        $key = $this->rule->indexKey($value);

        // The rule itself decides where a value it cannot key sorts.
        if ($key === null) {
            return $this->rule->compare(
                $value,
                $this->assertion,
            );
        }

        return strcmp(
            $key,
            $this->key,
        );
    }

    public function matches(string $value): bool
    {
        $key = $this->rule->indexKey($value);

        if ($key === null) {
            return $this->rule->equals(
                $value,
                $this->assertion,
            );
        }

        return $key === $this->key;
    }
}
