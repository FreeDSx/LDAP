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

use FreeDSx\Ldap\Schema\Matching\PreparedAssertionInterface;
use FreeDSx\Ldap\Schema\Schema;

/**
 * An assertion naming nothing the schema defines, compared by its spelling under the rule prepared for it.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class UnresolvedObjectIdentifierAssertion implements PreparedAssertionInterface
{
    public function __construct(
        private Schema $schema,
        private PreparedAssertionInterface $spelling,
    ) {}

    /**
     * A value is ordered by the identifier it resolves to, as the rule orders two values.
     */
    public function compare(string $value): int
    {
        return $this->spelling->compare($this->schema->oidFor($value) ?? $value);
    }

    public function matches(string $value): bool
    {
        return $this->spelling->matches($value);
    }
}
