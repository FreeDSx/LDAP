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
use FreeDSx\Ldap\Schema\Matching\NameAndOptionalUid;
use FreeDSx\Ldap\Schema\Matching\PreparedAssertionInterface;

use function strcmp;

/**
 * A name and optional identifier assertion parsed once, with each part prepared by the rule that compares it.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class NameAndOptionalUidAssertion implements PreparedAssertionInterface
{
    /**
     * @param ?string $key The assertion's index key, or null when its rule cannot key it.
     * @param ?PreparedAssertionInterface $uid The prepared identifier, or null when the assertion has none.
     */
    public function __construct(
        private IndexableComparatorInterface $rule,
        private ?string $key,
        private PreparedAssertionInterface $name,
        private ?PreparedAssertionInterface $uid,
    ) {}

    /**
     * Ordered by the stored keys where both sides have one, as the rule orders values.
     */
    public function compare(string $value): int
    {
        $key = $this->key === null
            ? null
            : $this->rule->indexKey($value);

        if ($key !== null && $this->key !== null) {
            return strcmp(
                $key,
                $this->key,
            );
        }

        return $this->compareParts(NameAndOptionalUid::parse($value));
    }

    /**
     * Matched by parts: a name ending in an escaped '#' can share its key with a name and an identifier.
     */
    public function matches(string $value): bool
    {
        $parsed = NameAndOptionalUid::parse($value);

        if (!$this->name->matches($parsed->name)) {
            return false;
        }

        if ($parsed->uid === null || $this->uid === null) {
            return $parsed->uid === null && $this->uid === null;
        }

        return $this->uid->matches($parsed->uid);
    }

    private function compareParts(NameAndOptionalUid $value): int
    {
        $byName = $this->name->compare($value->name);

        if ($byName !== 0) {
            return $byName;
        }

        // An absent identifier sorts before any present one.
        if ($value->uid === null || $this->uid === null) {
            return ($value->uid !== null) <=> ($this->uid !== null);
        }

        return $this->uid->compare($value->uid);
    }
}
