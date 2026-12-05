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

use FreeDSx\Ldap\Schema\Matching\Comparator\IntegerComparator;
use FreeDSx\Ldap\Schema\Matching\PreparedAssertionInterface;

use function strcmp;

/**
 * An integer assertion held in its canonical form, or null when it is not an integer.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class IntegerAssertion implements PreparedAssertionInterface
{
    public function __construct(
        private string $assertion,
        private ?string $canonical,
    ) {}

    public function compare(string $value): int
    {
        $canonical = IntegerComparator::canonical($value);

        if ($canonical === null || $this->canonical === null) {
            return strcmp(
                $value,
                $this->assertion,
            );
        }

        return IntegerComparator::compareCanonical(
            $canonical,
            $this->canonical,
        );
    }

    public function matches(string $value): bool
    {
        return $this->canonical !== null
            && IntegerComparator::canonical($value) === $this->canonical;
    }
}
