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

use FreeDSx\Ldap\Schema\Matching\NormalizingComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedAssertionInterface;

/**
 * An assertion prepared by a delegate rule that only ever sees normalized values.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class NormalizedAssertion implements PreparedAssertionInterface
{
    public function __construct(
        private NormalizingComparatorInterface $rule,
        private PreparedAssertionInterface $inner,
    ) {}

    public function compare(string $value): int
    {
        return $this->inner->compare($this->rule->normalize($value));
    }

    public function matches(string $value): bool
    {
        return $this->inner->matches($this->rule->normalize($value));
    }
}
