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

use FreeDSx\Ldap\Schema\Matching\PreparedAssertionInterface;

/**
 * An ordering rule's assertion, matched in an extensible match item by any value ordered below it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class LessThanAssertion implements PreparedAssertionInterface
{
    public function __construct(private PreparedAssertionInterface $ordering) {}

    public function compare(string $value): int
    {
        return $this->ordering->compare($value);
    }

    public function matches(string $value): bool
    {
        return $this->ordering->compare($value) < 0;
    }
}
