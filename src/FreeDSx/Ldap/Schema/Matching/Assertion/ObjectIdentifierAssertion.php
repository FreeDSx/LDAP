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
use FreeDSx\Ldap\Schema\Schema;

/**
 * An assertion naming something the schema defines, held as the object identifier it resolves to.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ObjectIdentifierAssertion implements PreparedAssertionInterface
{
    public function __construct(
        private Schema $schema,
        private MatchingRuleComparatorInterface $unresolved,
        private string $assertion,
        private string $oid,
    ) {}

    public function compare(string $value): int
    {
        return $this->unresolved->compare(
            $this->schema->oidFor($value) ?? $value,
            $this->oid,
        );
    }

    public function matches(string $value): bool
    {
        $oid = $this->schema->oidFor($value);

        // A value naming nothing the schema defines has only its spelling to be compared on.
        if ($oid === null) {
            return $this->unresolved->equals(
                $value,
                $this->assertion,
            );
        }

        return $oid === $this->oid;
    }
}
