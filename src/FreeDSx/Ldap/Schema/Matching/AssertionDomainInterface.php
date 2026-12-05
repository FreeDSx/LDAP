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

namespace FreeDSx\Ldap\Schema\Matching;

/**
 * A rule that applies to only some of the values its syntax allows, leaving an assertion outside them Undefined.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface AssertionDomainInterface
{
    /**
     * Whether the rule can be applied with this assertion.
     */
    public function accepts(string $assertion): bool;
}
